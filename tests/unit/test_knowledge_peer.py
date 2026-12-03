"""Signed Knowledge decisions and loopback integration; test keys only."""

from __future__ import annotations

import copy
from dataclasses import replace

import pytest
from nacl.signing import SigningKey

#: A well-formed SPKI pin. The committed TLS fixtures it once named left with
#: the artifact egress client (ADR-0016); only the shape matters here.
SERVER_PIN = "sha256:" + "1e" * 32

from azazel_nexus.knowledge_peer import (
    CAPABILITY_DOMAIN,
    REGISTRY_DOMAIN,
    RESPONSE_DOMAIN,
    SCHEMA,
    KnowledgeRefused,
    canonical,
    load_registry,
    prepare_query,
)
from azazel_nexus.lite_service import LiteReading, LiteState
from azazel_nexus.sanitizer import PrivacyClass, SanitizerPolicy

REGISTRY_KEY = SigningKey(bytes(range(32)))
PEER_KEY = SigningKey(bytes(range(32, 64)))
NOW = "2026-10-18T00:00:00Z"
ISSUED = "2026-10-17T00:00:00Z"
EXPIRES = "2026-10-19T00:00:00Z"
EMPTY = LiteReading(LiteState.UNAVAILABLE, "no cache")
CACHE = LiteReading(
    LiteState.AVAILABLE,
    "verified",
    artifact_digest="sha256:cache",
    served=({"id": "attack-T1059"},),
)
POLICY = SanitizerPolicy.from_mapping(
    {
        "version": "knowledge-test-1",
        "remote_default": "deny",
        "classes": {
            "P1-sanitized": {"remote": "allow", "fields": ["indicator", "subject"]}
        },
        "aliases": ["subject"],
        "redactions": ["secret"],
        "limits": {"max_bytes": 2048},
    }
)


def signed(doc, domain, key=PEER_KEY):
    return key.sign(domain + canonical(doc)).signature + canonical(doc)


def registry_doc(port=443):
    return {
        "schema": SCHEMA,
        "commissioning_digest": "test-commissioning",
        "issued_at": ISSUED,
        "expires_at": EXPIRES,
        "version": 1,
        "peers": [
            {
                "endpoint": {
                    "provider_id": "az04-test",
                    "host": "fetch.azazel.test",
                    "port": port,
                    "path_template": "/knowledge/v1",
                    "model_id": "knowledge-v1",
                    "certificate_pin": SERVER_PIN,
                    "client_identity": "knowledge-test",
                    "max_request_bytes": 4096,
                    "max_response_bytes": 8192,
                    "deadline_seconds": 1,
                    "allowed_privacy_classes": ["P1-sanitized"],
                },
                "addresses": ["127.0.0.1"],
                "public_key": bytes(PEER_KEY.verify_key).hex(),
                "max_inflight": 1,
            }
        ],
    }


def commissioned(doc=None, raw=None):
    return load_registry(
        raw
        if raw is not None
        else signed(doc or registry_doc(), REGISTRY_DOMAIN, REGISTRY_KEY),
        keys={"knowledge-registry": bytes(REGISTRY_KEY.verify_key)},
        commissioning_digest="test-commissioning",
        now=NOW,
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "expiry",
        "commissioning",
        "signature-role",
        "version",
        "address",
        "pin",
        "path",
        "class",
        "queue",
        "shared-key",
        "deadline",
        "duplicate",
        "no-address",
        "two-addresses",
        "same-address-twice",
    ],
)
def test_registry_failures(mutation):
    doc = registry_doc()
    entry = doc["peers"][0]
    endpoint = entry["endpoint"]
    if mutation == "expiry":
        doc["expires_at"] = NOW
    elif mutation == "commissioning":
        doc["commissioning_digest"] = "elsewhere"
    elif mutation == "version":
        doc["version"] = True
    elif mutation == "address":
        entry["addresses"] = ["arbitrary.example"]
    elif mutation == "no-address":
        entry["addresses"] = []
    elif mutation == "two-addresses":
        entry["addresses"] = ["127.0.0.1", "127.0.0.2"]
    elif mutation == "same-address-twice":
        entry["addresses"] = ["127.0.0.1", "127.0.0.1"]
    elif mutation == "pin":
        endpoint["certificate_pin"] = ""
    elif mutation == "path":
        endpoint["path_template"] = "/knowledge/v1\r\nInjected: true"
    elif mutation == "class":
        endpoint["allowed_privacy_classes"] = ["P2-mission"]
    elif mutation == "queue":
        entry["max_inflight"] = 100
    elif mutation == "shared-key":
        entry["public_key"] = bytes(REGISTRY_KEY.verify_key).hex()
    elif mutation == "deadline":
        endpoint["deadline_seconds"] = 999
    elif mutation == "duplicate":
        doc["peers"].append(copy.deepcopy(entry))
    raw = signed(
        doc,
        CAPABILITY_DOMAIN if mutation == "signature-role" else REGISTRY_DOMAIN,
        REGISTRY_KEY,
    )
    with pytest.raises(KnowledgeRefused):
        commissioned(raw=raw)


def test_unknown_symbol_and_expired_registry():
    registry = commissioned()
    with pytest.raises(KnowledgeRefused):
        registry.resolve("https://arbitrary.test", now=NOW)
    with pytest.raises(KnowledgeRefused):
        registry.resolve("az04-test", now=EXPIRES)


def test_outer_request_budget_includes_envelope():
    registry = commissioned()
    peer = registry.resolve("az04-test", now=NOW)
    peer = replace(peer, endpoint=replace(peer.endpoint, max_request_bytes=100))
    with pytest.raises(KnowledgeRefused):
        prepare_query(
            peer,
            frame={"indicator": "test"},
            privacy_class=PrivacyClass.P1_SANITIZED,
            policy=POLICY,
            mission="m",
            alias_key=b"test",
            correlation="a" * 32,
        )


@pytest.mark.parametrize("kind", ["capability", "response"])
@pytest.mark.parametrize(
    "mutation",
    [
        "ok",
        "signature",
        "expired",
        "future",
        "offset",
        "naive",
        "schema",
        "correlation",
        "unknown",
        "structure",
    ],
)
def test_signed_protocol_decisions_without_transport(kind, mutation):
    from azazel_nexus.knowledge_peer import negotiate, read_context

    peer = commissioned().resolve("az04-test", now=NOW)
    doc = {
        "schema": SCHEMA,
        "peer_id": "az04-test",
        "correlation": "c" * 32,
        "issued_at": ISSUED,
        "expires_at": EXPIRES,
    }
    if kind == "capability":
        doc.update(versions=[1], capabilities=["advisory-context"])
        domain, reader = CAPABILITY_DOMAIN, negotiate
    else:
        doc.update(bundle_version="test-1", facts=["reference"], inferences=["advice"])
        domain, reader = RESPONSE_DOMAIN, read_context
    if mutation == "expired":
        doc["expires_at"] = NOW
    elif mutation == "future":
        doc["issued_at"] = EXPIRES
    elif mutation == "offset":
        # Equivalent expiry instant, using an offset, must still be expired.
        doc["expires_at"] = "2026-10-18T09:00:00+09:00"
    elif mutation == "naive":
        doc["expires_at"] = "2026-10-19T00:00:00"
    elif mutation == "schema":
        doc["schema"] = "unknown"
    elif mutation == "correlation":
        doc["correlation"] = "d" * 32
    elif mutation == "unknown":
        doc["action"] = "execute"
    elif mutation == "structure":
        doc["versions" if kind == "capability" else "facts"] = {}
    raw = signed(doc, domain)
    if mutation == "signature":
        raw = b"x" * 64 + raw[64:]
    if mutation == "ok":
        context = reader(raw, peer=peer, correlation="c" * 32, now=NOW)
        if context:
            assert context.facts == ("reference",) and context.inferences == ("advice",)
    else:
        with pytest.raises(KnowledgeRefused):
            reader(raw, peer=peer, correlation="c" * 32, now=NOW)


def test_three_supply_states_never_move_edge_authority():
    from test_core_lite_integration import cognition

    from azazel_nexus.capability import CapabilityState
    from azazel_nexus.integration import EdgePresence, build_view
    from azazel_nexus.knowledge_peer import PeerContext
    from azazel_nexus.lite_service import knowledge_context

    context = PeerContext(
        "az04-test", "fixture-1", EXPIRES, "a" * 32, ("fact",), ("advice",)
    )
    readings = [
        knowledge_context(CACHE, correlation="a" * 32, peer=context),
        knowledge_context(CACHE, correlation="b" * 32),
        knowledge_context(EMPTY, correlation="c" * 32),
    ]
    assert [r.source_class for r in readings] == [
        "full-node context",
        "embedded cache",
        "no-context",
    ]
    views = [
        build_view(
            capability=CapabilityState.CORE,
            knowledge=CACHE if r.embedded_claims else EMPTY,
            cognition=cognition(),
            edge=EdgePresence.ABSENT,
            knowledge_peer=r.peer_context is not None,
        )
        for r in readings
    ]
    assert len({(v.enforcement_capable, v.baseline_ready, v.edge) for v in views}) == 1
    assert all(not r.blocks_core() for r in readings)
    assert all(
        set(r.as_event())
        == {
            "event_type",
            "source_class",
            "correlation",
            "reason",
            "asset_version",
            "freshness",
            "trust",
        }
        for r in readings
    )


