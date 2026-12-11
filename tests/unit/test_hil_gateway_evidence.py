"""Contract tests with synthetic gateway evidence only."""
import hashlib

import pytest

from azazel_nexus.audit import canonical_event_bytes
from azazel_nexus.commissioning import GATEWAY_ROLES
from azazel_nexus.edge_package import BOUND_COMPONENTS
from azazel_nexus.hil_records import GATEWAY_HG07_SCHEMA, Status, validate_record
from azazel_nexus.hil_records.gateway import REFS, UNITS, validate_gateway_gate

from test_hil_records import fixture_record


def _digest(value):
    return "sha256:" + value * 64


def _hmac(value):
    return "hmac-sha256:" + value * 64


def gateway_protocol_fixture():
    record = fixture_record(GATEWAY_HG07_SCHEMA)
    record.update(gate_id="HG-07", dut_id="dut-" + "b" * 32)
    phases = {}
    for index, name in enumerate(("grant", "withdrawal", "reconnect", "recovery")):
        available = name in ("grant", "recovery")
        phases[name] = {
            "boot_fingerprint": _hmac("e" if name == "recovery" else "a"),
            "sequence": index,
            "generation_digest": _digest("b"),
            "archive_digest": _digest("a"),
            "acquisition_epoch_hmac": _hmac(str(index)) if available else None,
            "state": "ready" if available else "commissioning_required",
            "reason": "unique_signed_observation_match" if available else "observation_identity_changed",
            "units": dict.fromkeys(UNITS, "active" if available else "inactive"),
            "real_dbus": True,
        }
    record["observations"] = {
        "scope": "gateway",
        "platform": {"os": "debian", "version": "13", "uname_machine": "x86_64", "dpkg_arch": "amd64"},
        "roles": {name: _hmac(str(index)) for index, name in enumerate(GATEWAY_ROLES)},
        "signed_identity_bound": True,
        "package": {
            "version": "0.2.0",
            "archive_digest": _digest("a"),
            "component_digests": dict.fromkeys(BOUND_COMPONENTS, _digest("d")),
            "real_packager": True,
            "fixed_install_location": True,
            "issuer_signature_verified": True,
            "verify_capability": "gateway_observation_v1",
            "real_binary_health": True,
        },
        "phases": phases,
        **{field: field + ".txt" for field in REFS},
    }
    return record


@pytest.fixture
def gateway_record():
    return gateway_protocol_fixture()


def _manifest(record):
    return {
        "gate_ids": ["HG-07"],
        "A": {"artifacts": {
            record["observations"][field]: {"sha256": hashlib.sha256(field.encode()).hexdigest()}
            for field in REFS
        }},
    }


def test_complete_gateway_shape_without_passive_claims(gateway_record):
    reasons = []
    validate_gateway_gate(gateway_record, _manifest(gateway_record), reasons)
    assert reasons == []
    result = validate_record(gateway_record)
    assert result.status is Status.REFUSED
    assert any("fixture/synthetic refused" in reason for reason in result.reasons)


@pytest.mark.parametrize(("path", "value", "expected"), [
    (("platform", "dpkg_arch"), "arm64", "Debian 13 amd64"),
    (("scope",), "passive", "Debian 13 amd64"),
    (("roles", "protected_ap"), _hmac("0"), "distinct authenticated physical roles"),
    (("signed_identity_bound",), 1, "distinct authenticated physical roles"),
    (("package", "version"), "0.1.0", "authenticated healthy gateway package"),
    (("package", "issuer_signature_verified"), "yes", "authenticated healthy gateway package"),
    (("package", "component_digests"), {}, "pinned component digests"),
    (("package", "real_binary_health"), False, "authenticated healthy gateway package"),
    (("phases", "grant", "real_dbus"), False, "boot/approval/state proof failed"),
    (("phases", "withdrawal", "boot_fingerprint"), _hmac("c"), "require the grant boot"),
    (("phases", "withdrawal", "sequence"), 2, "reconnect order required"),
    (("phases", "reconnect", "units", UNITS[1]), "active", "D-Bus unit states differ"),
    (("phases", "reconnect", "acquisition_epoch_hmac"), _hmac("f"), "acquisition scope differs"),
    (("phases", "recovery", "generation_digest"), _digest("8"), "same published generation"),
    (("phases", "recovery", "archive_digest"), _digest("8"), "boot/approval/state proof failed"),
    (("phases", "recovery", "acquisition_epoch_hmac"), _hmac("0"), "fresh acquisition"),
    (("phases", "recovery", "boot_fingerprint"), _hmac("a"), "recovery requires a new boot"),
])
def test_gateway_forged_or_missing_observations_refused(gateway_record, path, value, expected):
    target = gateway_record["observations"]
    for field in path[:-1]:
        target = target[field]
    target[path[-1]] = value
    result = validate_record(gateway_record)
    assert result.status is Status.REFUSED
    assert any(expected in reason for reason in result.reasons)


def test_legacy_shape_cannot_substitute_gateway_evidence(gateway_record):
    gateway_record["schema"] = "azazel-nexus/hil-gate/v1"
    result = validate_record(gateway_record)
    assert result.status is Status.REFUSED
    assert "observations.edge_baseline_ready: required outcome absent or failed" in result.reasons


@pytest.mark.parametrize("invalid", ["absent", "duplicate", "record", "empty", "wrong-gate"])
def test_gateway_references_must_be_distinct_in_signed_manifest(gateway_record, invalid):
    manifest = _manifest(gateway_record)
    entries = manifest["A"]["artifacts"]
    first, second, *_ = entries
    if invalid == "absent":
        del entries[first]
    elif invalid == "record":
        entries[first]["sha256"] = hashlib.sha256(canonical_event_bytes(gateway_record)).hexdigest()
    elif invalid == "duplicate":
        entries[first]["sha256"] = entries[second]["sha256"]
    elif invalid == "empty":
        entries[first]["sha256"] = hashlib.sha256(b"").hexdigest()
    else:
        manifest["gate_ids"] = ["HG-01"]
    reasons = []
    validate_gateway_gate(gateway_record, manifest, reasons)
    assert any("gateway artifacts" in reason or "gateway evidence artifacts" in reason for reason in reasons)


def test_a_gateway_signed_without_protected_ethernet_records_the_role_as_null(gateway_record):
    """ADR-0026: the key stays; null is the signed absence, and only for that role."""
    gateway_record["observations"]["roles"]["protected_wired"] = None
    reasons = []
    validate_gateway_gate(gateway_record, _manifest(gateway_record), reasons)
    assert reasons == []


@pytest.mark.parametrize("role", ["wan", "protected_ap"])
def test_only_the_protected_ethernet_role_may_be_null(gateway_record, role):
    gateway_record["observations"]["roles"][role] = None
    reasons = []
    validate_gateway_gate(gateway_record, _manifest(gateway_record), reasons)
    assert any("distinct authenticated physical roles" in reason for reason in reasons)


def test_the_protected_ethernet_role_may_not_be_left_out(gateway_record):
    del gateway_record["observations"]["roles"]["protected_wired"]
    reasons = []
    validate_gateway_gate(gateway_record, _manifest(gateway_record), reasons)
    assert any("distinct authenticated physical roles" in reason for reason in reasons)
