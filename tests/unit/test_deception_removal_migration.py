"""Commissioning signed by an older build, with a Deception scope, after the removal.

Deception Lite was removed on 2026-12-02. A node commissioned by an older
build may hold a `commissioning-proposal/v3` (or a v4 carrying a
`deception_scope`) signed by its operator. This build cannot restore such a
proposal, so:

1. the retained proposal, the full evidence and the M.I.O. selection read from
   it are all refused (the selection falls back to CORE);
2. an activation pass given that evidence grants nothing: every governed unit
   stays masked, no grant marker is written and no floor is raised; and
3. commissioning the same hardware again, with a proposal this build makes and
   a new operator signature, gives evidence the pass accepts once a new
   generation and approval are published for it.

Nothing is rewritten in place: the old signed files are refused, never
"upgraded", because a signature over a scope cannot be made to mean a
proposal without one.
"""

from __future__ import annotations

import json
import os

import pytest
from nacl.signing import SigningKey

pytest.importorskip("azazel_fabric")
from azazel_fabric.provisioning_contracts import HardwareInventory, ResourceProfile, TopologyProfile
from azazel_fabric.testing.provisioning import (
    golden_hardware_inventory,
    golden_resource_profile,
    golden_topology_profile,
)

from azazel_nexus.activation import CORE_UNITS, UnitState
from azazel_nexus.commissioning_approval import (
    commissioning_proposal_payload,
    verify_retained_commissioning_proposal,
)
from azazel_nexus.commissioning_evidence import CommissioningEvidence, verify_commissioning_evidence
from azazel_nexus.fabric_boundary import CommissioningRecordUnavailable, restore_commissioning_inputs
from azazel_nexus.observe_baseline import build_observe_baseline, evidence_commissioning_digest
from azazel_nexus.operator_trust import ApprovalPurpose, ApprovalRefused, OperatorTrust, approval_message

#: What a clock-lab build wrote into a v4 proposal (ADR-0011, retired by ADR-0013).
CLOCK_POLICY = {"contract_id": "nexus-clocklab-v1", "skew_budget_us": 5000,
                "health_max_age_ms": 5000}
SCOPE = {"approved_v4": ["10.20.0.0/24"], "bridge_prefix": "10.255.196.0/30",
         "ingress_role": "deception_bridge"}
KEY = b"k" * 32


def _context():
    return dict(inventory=HardwareInventory.model_validate(golden_hardware_inventory()),
                resource_profile=ResourceProfile.model_validate(golden_resource_profile()),
                topology_profile=TopologyProfile.model_validate(golden_topology_profile()),
                record_id="record-synthetic", operator="operator-a",
                confirmed_at="2026-10-13T00:00:00Z")


def _bridged(context):
    """The node as an older build commissioned it: a second interface confirmed
    `deception_bridge` (a role Fabric still defines)."""
    topology = context["topology_profile"]
    observation = topology.commissioned_assignments[0]
    bridge = observation.model_copy(update={
        "assignment_id": "assign-golden-2", "role": "deception_bridge",
        "selector": observation.selector.model_copy(update={
            "bus_path": "pci-0000:03:00.0", "permanent_mac": "02:00:00:00:00:0b",
            "serial": "NIC-B-0002", "physical_label": "LAN2"})})
    return dict(context, topology_profile=TopologyProfile.model_validate(topology.model_copy(update={
        "commissioned_assignments": (observation, bridge),
        "unassigned_interface_keys": ()}).model_dump(mode="json")))


def _legacy(schema="v3"):
    """The bytes an older build signed: this build's v2 (or v4) plus the scope.

    Built by hand because this build no longer makes them. The layout is the
    older build's: the same canonical JSON, the schema raised, the scope added.
    """
    context = _bridged(_context())
    document = json.loads(commissioning_proposal_payload(**context, mio_profile="FULL"))
    if schema == "v4":
        # v4 added the clock lab's policy (removed with it, ADR-0013). Its
        # inner shape is never read: the section alone is refused.
        document["clock_policy"] = dict(CLOCK_POLICY)
    document["schema"] = f"azazel-nexus/commissioning-proposal/{schema}"
    document["deception_scope"] = dict(SCOPE)
    return context, json.dumps(document, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False).encode("utf-8")


def _sign(key, payload):
    return key.sign(approval_message(ApprovalPurpose.COMMISSIONING_PROPOSAL, payload)).signature


@pytest.fixture(autouse=True)
def _not_a_lab_host(monkeypatch):
    monkeypatch.setattr("azazel_nexus.lab_host.is_lab_host", lambda: False)


@pytest.fixture
def operator():
    key = SigningKey.generate()
    return key, OperatorTrust({"operator-a": bytes(key.verify_key)})


# -- 1. what was signed before is refused, not upgraded ----------------------


def test_this_build_cannot_make_a_proposal_with_a_scope():
    with pytest.raises(TypeError):
        commissioning_proposal_payload(**_bridged(_context()), mio_profile="FULL",
                                       deception_scope=dict(SCOPE))


@pytest.mark.parametrize("schema", ["v3", "v4"])
def test_a_retained_legacy_proposal_is_not_restored(schema):
    _, payload = _legacy(schema)
    with pytest.raises(CommissioningRecordUnavailable):
        restore_commissioning_inputs(json.loads(payload))


@pytest.mark.parametrize("schema", ["v3", "v4"])
def test_its_operator_signature_no_longer_verifies_anything(operator, schema):
    key, trust = operator
    context, payload = _legacy(schema)
    with pytest.raises(ApprovalRefused):
        verify_retained_commissioning_proposal(
            trust=trust, payload=payload, signature=_sign(key, payload),
            expected_payload=payload, operator="operator-a",
            node_id=context["inventory"].node_id)
    with pytest.raises(ApprovalRefused, match="complete commissioning evidence refused"):
        verify_commissioning_evidence(
            trust=trust, expected_payload=payload, payload=payload,
            signature=_sign(key, payload), node_id=context["inventory"].node_id,
            current_inventory=context["inventory"], protection_key=KEY)


def test_a_v4_proposal_without_a_scope_is_not_restored_either():
    """The clock lab's v4 is retired on its own (ADR-0013), scope or none."""
    document = json.loads(commissioning_proposal_payload(**_bridged(_context()),
                                                         mio_profile="FULL"))
    document["schema"] = "azazel-nexus/commissioning-proposal/v4"
    document["clock_policy"] = dict(CLOCK_POLICY)
    with pytest.raises(CommissioningRecordUnavailable):
        restore_commissioning_inputs(document)
    document["schema"] = "azazel-nexus/commissioning-proposal/v2"
    with pytest.raises(CommissioningRecordUnavailable):
        restore_commissioning_inputs(document)


def test_removing_the_scope_does_not_rescue_the_old_signature(operator):
    """The operator signed the scope. Bytes without it are bytes nobody signed."""
    key, trust = operator
    context, payload = _legacy()
    signature = _sign(key, payload)
    document = json.loads(payload)
    del document["deception_scope"]
    document["schema"] = "azazel-nexus/commissioning-proposal/v2"
    stripped = json.dumps(document, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    assert restore_commissioning_inputs(json.loads(stripped))  # a valid v2 shape
    with pytest.raises(ApprovalRefused):
        verify_commissioning_evidence(
            trust=trust, expected_payload=stripped, payload=stripped, signature=signature,
            node_id=context["inventory"].node_id, current_inventory=context["inventory"],
            protection_key=KEY)


def test_the_mio_selection_from_a_legacy_proposal_is_core(tmp_path, monkeypatch):
    from azazel_nexus import commissioning_draft
    from azazel_nexus.mio_profile import MioProfile
    from azazel_nexus_runtime import mio_commissioning, mio_entryd

    key = SigningKey.generate()
    monkeypatch.setattr(commissioning_draft, "_MIO_CREDENTIALS", tmp_path)
    monkeypatch.setattr(mio_commissioning, "_cache_key", None)
    context, payload = _legacy()
    (tmp_path / "mio-node").write_text("node_id: " + context["inventory"].node_id + "\n")
    (tmp_path / "mio-trust").write_text(json.dumps({
        "schema": "azazel-nexus/operator-trust/v1",
        "keys": {"operator-a": bytes(key.verify_key).hex()}, "revoked": []}))
    for name, value in (("commissioning-proposal.expected.json", payload),
                        ("commissioning-proposal.json", payload),
                        ("commissioning-proposal.sig", _sign(key, payload))):
        (tmp_path / ("mio-profile_" + name)).write_bytes(value)
    for path in tmp_path.iterdir():
        path.chmod(0o400)
    assert mio_entryd.commissioned_profile() is MioProfile.CORE


# -- 2 and 3. the activation pass: refused, then re-commissioned -------------


def _evidence_producer(trust, key, payload, context):
    def produce():
        return verify_commissioning_evidence(
            trust=trust, expected_payload=payload, payload=payload,
            signature=_sign(key, payload), node_id=context["inventory"].node_id,
            current_inventory=context["inventory"], protection_key=KEY)
    return produce


def test_legacy_evidence_fails_closed_and_recommissioning_restores_activation(
        tmp_path, monkeypatch):
    from azazel_nexus_runtime import activated, activation_markers
    from test_runtime_activation_pass import SCOPE as UNITS
    from test_runtime_activation_pass import World, _assert_refused, _owned_by_the_test

    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid())
    monkeypatch.setattr(activated, "_collect_input_status", lambda _root: {})
    _owned_by_the_test(monkeypatch)
    world = World(tmp_path)
    key = world.key  # the enrolled operator signs commissioning and approval

    # The node as an older build left it: the legacy evidence on disk.
    context, legacy = _legacy()
    outcome = world.run(commissioning_evidence=_evidence_producer(world.trust, key, legacy, context))
    _assert_refused(world, outcome, ["authenticated_commissioning", "inventory_binding"])
    assert all(world.manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS)

    # The operator commissions the same hardware again with this build: a
    # proposal this build makes, a new signature, a new generation bound to
    # it, and a new activation approval. Nothing old is reused.
    fresh_context = _context()
    fresh = commissioning_proposal_payload(**fresh_context, mio_profile="FULL")
    assert json.loads(fresh)["schema"] == "azazel-nexus/commissioning-proposal/v2"
    produce = _evidence_producer(world.trust, key, fresh, fresh_context)
    evidence = produce()
    assert type(evidence) is CommissioningEvidence
    world.evidence = evidence
    world.generation = world.store.create(
        build_observe_baseline(
            units=list(world.policy.units),
            unit_files={unit: world.unit_files[unit] for unit in world.policy.units}),
        created_at="2026-10-20T00:30:00Z",
        commissioning_digest=evidence_commissioning_digest(evidence),
        commissioning_evidence_binding=evidence.binding,
    )
    world.sign()
    outcome = world.run(commissioning_evidence=produce)
    assert sorted(outcome.granted) == list(UNITS)
    assert world.markers() == list(UNITS)


def test_the_old_approval_does_not_carry_over_to_the_new_commissioning(tmp_path, monkeypatch):
    """An approval signed for the old commissioning names the old evidence."""
    from azazel_nexus_runtime import activated, activation_markers
    from test_runtime_activation_pass import World, _owned_by_the_test

    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid())
    monkeypatch.setattr(activated, "_collect_input_status", lambda _root: {})
    _owned_by_the_test(monkeypatch)
    world = World(tmp_path)
    key = world.key  # the enrolled operator signs commissioning and approval
    fresh_context = _context()
    fresh = commissioning_proposal_payload(**fresh_context, mio_profile="FULL")
    produce = _evidence_producer(world.trust, key, fresh, fresh_context)
    # Same generation and approval as before: bound to the previous evidence.
    outcome = world.run(commissioning_evidence=produce)
    assert outcome.granted == ()
    assert all(world.manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS)
    assert world.markers() is None
