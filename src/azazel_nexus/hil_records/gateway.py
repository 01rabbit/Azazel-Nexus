"""Attested HG-07 observations for the commissioned gateway path."""

from __future__ import annotations

import hashlib
import re

from azazel_nexus.audit import canonical_event_bytes
from azazel_nexus.commissioning import GATEWAY_ROLES
from azazel_nexus.edge_package import BOUND_COMPONENTS

from .contracts import HMAC, anonymous_dut
from .evidence import SAFE_NAME

SCHEMA = "azazel-nexus/hil-gateway-hg07/v1"
UNITS = (
    "azazel-gateway-observation-watch.service",
    "azazel-edge-gateway-source.service",
    "azazel-edge-gateway.service",
)
REFS = (
    "edge_build_ref", "installed_package_ref", "platform_ref", "commissioning_ref",
    "probe_ref", "grant_ref", "withdrawal_ref", "reconnect_ref", "recovery_ref",
)
_PHASES = {
    "grant": ("ready", "unique_signed_observation_match"),
    "withdrawal": ("commissioning_required", "observation_identity_changed"),
    "reconnect": ("commissioning_required", "observation_identity_changed"),
    "recovery": ("ready", "unique_signed_observation_match"),
}
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_AMD64_VERSION = "0.2.0"
_EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()


def _map(value, fields):
    return isinstance(value, dict) and set(value) == set(fields)


def _match(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _validate_package(package, reasons):
    checks = ("real_packager", "fixed_install_location", "issuer_signature_verified",
              "real_binary_health")
    fields = ("version", "archive_digest", "component_digests", "verify_capability", *checks)
    if not _map(package, fields):
        reasons.append("observations.package: exact gateway package fields required")
        return
    if (package["version"] != _AMD64_VERSION
            or package["verify_capability"] != "gateway_observation_v1"
            or any(package[key] is not True for key in checks)):
        reasons.append("observations.package: authenticated healthy gateway package required")
    components = package["component_digests"]
    if (not _match(package["archive_digest"], _DIGEST)
            or not _map(components, BOUND_COMPONENTS)
            or not all(_match(value, _DIGEST) for value in components.values())):
        reasons.append("observations.package: gateway archive and pinned component digests required")


def _validate_phases(phases, archive_digest, reasons):
    if not _map(phases, _PHASES):
        reasons.append("observations.phases: grant, withdrawal, reconnect and recovery required")
        return
    fields = ("boot_fingerprint", "sequence", "generation_digest", "archive_digest",
              "acquisition_epoch_hmac", "state", "reason", "units", "real_dbus")
    for phase, outcome in _PHASES.items():
        snapshot = phases[phase]
        if not _map(snapshot, fields):
            reasons.append(f"observations.phases.{phase}: exact snapshot fields required")
            return
        if (not _match(snapshot["boot_fingerprint"], HMAC)
                or type(snapshot["sequence"]) is not int or snapshot["sequence"] < 0
                or not _match(snapshot["generation_digest"], _DIGEST)
                or snapshot["archive_digest"] != archive_digest
                or (snapshot["state"], snapshot["reason"]) != outcome
                or snapshot["real_dbus"] is not True):
            reasons.append(f"observations.phases.{phase}: gateway boot/approval/state proof failed")
        available = phase in ("grant", "recovery")
        units = snapshot["units"]
        acquisition = snapshot["acquisition_epoch_hmac"]
        has_expected_acquisition = _match(acquisition, HMAC) if available else acquisition is None
        if not has_expected_acquisition:
            reasons.append(f"observations.phases.{phase}: live acquisition scope differs")
        allowed_states = ("active",) if available else ("inactive", "failed")
        if not _map(units, UNITS) or any(state not in allowed_states for state in units.values()):
            reasons.append(f"observations.phases.{phase}: gateway D-Bus unit states differ")
    grant, withdrawal, reconnect, recovery = (phases[phase] for phase in _PHASES)
    original_boot = grant["boot_fingerprint"]
    if (withdrawal["boot_fingerprint"] != original_boot
            or reconnect["boot_fingerprint"] != original_boot
            or recovery["boot_fingerprint"] == original_boot):
        reasons.append("observations.phases: withdrawal and reconnect require the grant boot; recovery requires a new boot")
    if all(type(s["sequence"]) is int for s in (grant, withdrawal, reconnect)):
        if not grant["sequence"] < withdrawal["sequence"] < reconnect["sequence"]:
            reasons.append("observations.phases: grant, withdrawal and reconnect order required")
    if recovery["acquisition_epoch_hmac"] == grant["acquisition_epoch_hmac"]:
        reasons.append("observations.phases: recovery requires a fresh acquisition")
    if any(snapshot["generation_digest"] != grant["generation_digest"] for snapshot in phases.values()):
        reasons.append("observations.phases: snapshots must use the same published generation")


def validate_gateway_gate(record, manifest, reasons):
    if record.get("gate_id") != "HG-07":
        reasons.append("gate_id: gateway evidence is restricted to HG-07")
    fingerprint = record.get("dut_fingerprint")
    if _match(fingerprint, HMAC) and record.get("dut_id") != anonymous_dut(fingerprint):
        reasons.append("dut_id: gateway DUT label must derive from the host fingerprint")
    if record.get("hardware_class") != "8GiB":
        reasons.append("hardware_class: First Light gateway pilot requires 8GiB class")
    observations = record.get("observations")
    fields = ("scope", "platform", "roles", "signed_identity_bound", "package", "phases", *REFS)
    if not _map(observations, fields):
        reasons.append("observations: exact gateway HG-07 fields required")
        return
    if (observations["scope"] != "gateway"
            or observations["platform"] != {"os": "debian", "version": "13",
                                              "uname_machine": "x86_64", "dpkg_arch": "amd64"}):
        reasons.append("observations.scope: Debian 13 amd64 gateway required")
    roles = observations["roles"]
    # ADR-0026: protected_wired is null when the signed topology has no
    # protected Ethernet port; the key stays, and no other role may be null.
    present = ({role: value for role, value in roles.items()
                if not (role == "protected_wired" and value is None)}
               if isinstance(roles, dict) else {})
    if (observations["signed_identity_bound"] is not True or not _map(roles, GATEWAY_ROLES)
            or not all(_match(value, HMAC) for value in present.values())
            or len(set(present.values())) != len(present)):
        reasons.append("observations.roles: distinct authenticated physical roles required")

    package = observations["package"]
    _validate_package(package, reasons)
    _validate_phases(observations["phases"], package.get("archive_digest") if isinstance(package, dict)
                     else None, reasons)

    names = [observations[field] for field in REFS]
    if not all(_match(name, SAFE_NAME) for name in names) or len(set(names)) != len(names):
        reasons.append("observations: distinct named gateway evidence artifacts required")
    elif manifest is not None:
        entries = manifest["A"]["artifacts"]
        payload_digest = hashlib.sha256(canonical_event_bytes(record)).hexdigest()
        if "HG-07" not in manifest["gate_ids"] or any(name not in entries for name in names):
            reasons.append("observations: referenced gateway artifacts must be in the signed HG-07 manifest")
        else:
            digests = {entries[name]["sha256"] for name in names}
            if len(digests) != len(names) or payload_digest in digests or _EMPTY_DIGEST in digests:
                reasons.append("observations: gateway evidence artifacts must be nonempty and distinct from each other and the record")
