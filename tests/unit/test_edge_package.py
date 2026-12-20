"""Verifying the local Edge Core package, and the tie to the contract Edge ships (#44).

Two halves.

**The contract tie.** `contract/azazel-edge-core/` is a copy of what
Azazel-Edge commits ([Azazel-Edge#426](https://github.com/01rabbit/Azazel-Edge/pull/426)).
Every constant in `edge_package.py` is asserted against it here, so a pin that
drifts from the producer's contract fails on this side while a manifest field
added without regenerating the contract fails on Edge's. Neither repository
imports the other.

**The five checks.** They fail separately, they are reported separately, and
only `passed` counts. `not-checked` is a third answer, because a node that
reported a health failure it never attempted would have an operator chasing a
fault that does not exist.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path

import pytest

from azazel_nexus.activation import EdgeBaselineState
from azazel_nexus.edge_package import (
    CHECKS,
    PROBE_CONTRACT,
    PROBE_CONTRACT_V1,
    ProbeResult,
    read_current_boot_id,
    load_probe_result,
    parse_probe_result,
    HEALTHY_STATUS,
    ELF_IDENTITIES,
    PIN,
    PINS,
    elf_architecture,
    host_architecture,
    host_pin,
    REQUIRED_HEALTH_KEYS,
    REQUIRED_MANIFEST_KEYS,
    UNSIGNED_CAVEAT,
    EdgeInspection,
    EdgePackageRefused,
    Evidence,
    Finding,
    HealthAnswer,
    inspect,
    installed_package_digest,
    no_health_probe,
    no_running_probe,
    presence_of,
)
from azazel_nexus.integration import EdgePresence

from _edge_package_fixture import POLICY, archive, elf_stub, write_package
from azazel_nexus import edge_package

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "contract" / "azazel-edge-core"


def _contract(name: str) -> dict:
    return json.loads((CONTRACT / name).read_text(encoding="utf-8"))


# -- the tie to the contract Azazel-Edge ships -----------------------------


def test_every_pinned_field_is_what_the_vendored_pin_says():
    """A pin that drifted from the producer's contract would verify a fiction."""

    pin = _contract("pin.json")
    assert pin["contract"] == "azazel-edge-core/nexus-pin/v2"
    assert sorted(PINS) == sorted(pin["architectures"]) == ["aarch64", "x86_64"]
    for architecture, entry in PINS.items():
        assert entry.architecture == architecture
        assert entry.package == pin["package"]
        assert entry.version == pin["version"]
        assert entry.manifest_contract == pin["manifest_contract"]
        assert entry.health_contract == pin["health_contract"]
        assert entry.signed is pin["signed"] is False


def test_the_filenames_this_node_looks_for_are_the_ones_edge_writes():
    pin = _contract("pin.json")
    for architecture, entry in PINS.items():
        assert entry.manifest_name == pin["architectures"][architecture]["manifest"]
        assert entry.artifact_name == pin["architectures"][architecture]["artifact"]


def test_the_elf_identity_of_each_cpu_is_the_one_edge_lists():
    pin = _contract("pin.json")
    for architecture, identity in ELF_IDENTITIES.items():
        assert dict(identity) == pin["architectures"][architecture]["elf"]


def test_the_x86_64_pin_record_changes_only_by_the_manifest_contract():
    """`observe_baseline` binds `asdict(PIN)`; only the contract moved (v1 -> v2)."""

    from dataclasses import asdict

    assert asdict(PINS["x86_64"]) == {
        "package": "azazel-edge-core", "version": "0.1.0", "architecture": "x86_64",
        "manifest_contract": "azazel-edge-core/package-manifest/v2",
        "health_contract": "azazel-edge-core/health/v1", "signed": False,
    }


def test_pin_is_the_pin_of_the_cpu_this_test_runs_on():
    machine = {"x86_64": "x86_64", "aarch64": "aarch64"}[os.uname().machine]
    assert host_architecture() == machine
    assert PIN is PINS[machine] and host_pin() is PINS[machine]


def test_every_manifest_field_read_here_is_one_edge_promises():
    """Reading a field the producer does not promise is verifying nobody's output."""

    promised = set(_contract("manifest-schema.json")["keys"])
    assert set(REQUIRED_MANIFEST_KEYS) <= promised, (
        f"{sorted(set(REQUIRED_MANIFEST_KEYS) - promised)} are read here and "
        "are not in the manifest schema Azazel-Edge commits"
    )
    assert REQUIRED_MANIFEST_KEYS, "a vacuous subset check proves nothing"


def test_every_health_field_read_here_is_one_edge_promises():
    promised = set(_contract("health-schema.json")["keys"])
    assert set(REQUIRED_HEALTH_KEYS) <= promised
    assert REQUIRED_HEALTH_KEYS


def test_the_healthy_word_is_the_one_edge_uses():
    schema = _contract("health-schema.json")
    assert HEALTHY_STATUS == schema["healthy_status"]
    assert HEALTHY_STATUS != schema["unhealthy_status"]


def test_the_contract_demands_four_health_conditions_and_all_four_are_checked(tmp_path):
    """Named individually, because "we check health" is not a condition."""

    conditions = _contract("health-schema.json")["healthy_when"]
    assert len(conditions) == 4
    checked = (
        _health_finding(tmp_path, _report(), exit_code=3).evidence,     # exits 0
        _health_finding(tmp_path, "not json").evidence,                 # parses as JSON
        _health_finding(tmp_path, _report(contract="other")).evidence,  # contract matches
        _health_finding(tmp_path, _report(status="unhealthy")).evidence,  # status healthy
    )
    assert checked == (Evidence.FAILED,) * 4
    assert _health_finding(tmp_path, _report()).evidence is Evidence.PASSED


def test_the_contract_demands_six_separate_findings_and_six_words_exist():
    must = " ".join(_contract("pin.json")["consumer_must"])
    assert "six separate findings" in must
    words = {
        EdgePresence.ABSENT,
        EdgePresence.CORRUPT,
        EdgePresence.VERSION_MISMATCH,
        EdgePresence.DIGEST_MISMATCH,
        EdgePresence.UNHEALTHY,
        EdgePresence.NOT_RUNNING,
    }
    assert len({word.value for word in words}) == 6


def test_the_contract_forbids_claiming_baseline_ready_from_the_package_alone():
    must = " ".join(_contract("pin.json")["consumer_must"])
    assert "not claim edge-baseline-ready" in must


def test_the_provenance_note_says_where_the_copy_came_from():
    text = (CONTRACT / "PROVENANCE.md").read_text(encoding="utf-8")
    assert "Azazel-Edge" in text
    assert "copied, never edited here" in text


# -- fixtures: a package on disk -------------------------------------------


def _report(**overrides) -> str:
    report = {
        "contract": PIN.health_contract,
        "status": HEALTHY_STATUS,
        "version": PIN.version,
        "observe_only": True,
        "checks": [],
    }
    report.update(overrides)
    return json.dumps(report)


def _health_finding(tmp_path: Path, stdout: str, exit_code: int = 0) -> Finding:
    """Run one health answer through a complete inspection of a good package.

    Through a whole inspection rather than against the health function alone:
    what is being asserted is what an operator ends up reading, and a helper
    that reached past the assembly could pass while the assembly dropped the
    finding.
    """

    return inspect(
        _package(tmp_path), health=lambda: HealthAnswer(exit_code=exit_code, stdout=stdout)
    ).finding("health_endpoint_healthy")


def _manifest(**overrides) -> dict:
    manifest = {
        "contract": PIN.manifest_contract,
        "package": PIN.package,
        "version": PIN.version,
        "architecture": PIN.architecture,
        "artifact": PIN.artifact_name,
        "digest": "",
        "signed": False,
        "health": {"contract": PIN.health_contract},
        "posture": {"observe_only": True, "enforcement": False},
    }
    manifest.update(overrides)
    return manifest


#: A real package archive: a gzip'd tar carrying an ELF header of this host's
#: CPU, as Edge's packager lays it out. The CPU checks read that header.
GOOD_ARCHIVE = archive({"bin/azazel-edge-core": elf_stub(), "config/redirect_policy.yaml": POLICY})


def _package(
    tmp_path: Path,
    *,
    payload: bytes = GOOD_ARCHIVE,
    digest: str | None = None,
    manifest: dict | None = None,
    write_manifest: bool = True,
    write_artifact: bool = True,
    manifest_text: str | None = None,
) -> Path:
    root = tmp_path / "edge"
    root.mkdir(exist_ok=True)
    if write_artifact:
        (root / PIN.artifact_name).write_bytes(payload)
    document = _manifest() if manifest is None else manifest
    if digest is None:
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    if isinstance(document, dict) and document.get("digest") == "":
        document = {**document, "digest": digest}
    if write_manifest:
        (root / PIN.manifest_name).write_text(
            manifest_text if manifest_text is not None else json.dumps(document),
            encoding="utf-8",
        )
    return root


def _all_passing(root: Path) -> EdgeInspection:
    return inspect(
        root,
        health=lambda: HealthAnswer(exit_code=0, stdout=_report()),
        running=lambda: True,
    )


# -- the shape of an inspection --------------------------------------------


def test_the_five_checks_are_reported_in_a_fixed_order(tmp_path):
    inspection = _all_passing(_package(tmp_path))
    assert tuple(f.check for f in inspection.findings) == CHECKS


def test_the_five_checks_are_the_five_the_baseline_state_holds():
    """Same five, same order: `state()` builds the state positionally."""

    fields = tuple(EdgeBaselineState.__dataclass_fields__)
    assert fields[:len(CHECKS)] == CHECKS
    assert fields[len(CHECKS):] == ("observed_at", "package_version", "package_digest",
                                     "gateway_package_authenticated")


def test_all_five_passing_is_verified_ready(tmp_path):
    inspection = _all_passing(_package(tmp_path))
    assert inspection.ready is True
    assert inspection.presence is EdgePresence.VERIFIED_READY
    assert inspection.state().ready is True


def test_a_passing_inspection_still_carries_the_unsigned_caveat(tmp_path):
    """The limit of a verification belongs beside its result, not in a design doc."""

    inspection = _all_passing(_package(tmp_path))
    assert UNSIGNED_CAVEAT in inspection.caveats
    assert "not authenticity" in UNSIGNED_CAVEAT
    assert UNSIGNED_CAVEAT in json.dumps(inspection.as_event())


def test_an_inspection_with_no_caveat_is_refused(tmp_path):
    findings = _all_passing(_package(tmp_path)).findings
    with pytest.raises(EdgePackageRefused, match="no caveat"):
        EdgeInspection(findings=findings, presence=EdgePresence.VERIFIED_READY)


def test_an_inspection_missing_a_check_is_refused(tmp_path):
    findings = _all_passing(_package(tmp_path)).findings
    with pytest.raises(EdgePackageRefused, match="five checks"):
        EdgeInspection(
            findings=findings[:-1],
            presence=EdgePresence.VERIFIED_READY,
            caveats=(UNSIGNED_CAVEAT,),
        )


def test_an_inspection_whose_checks_are_reordered_is_refused(tmp_path):
    findings = _all_passing(_package(tmp_path)).findings
    with pytest.raises(EdgePackageRefused, match="five checks"):
        EdgeInspection(
            findings=findings[::-1],
            presence=EdgePresence.VERIFIED_READY,
            caveats=(UNSIGNED_CAVEAT,),
        )


def test_a_display_word_that_disagrees_with_the_decision_is_refused(tmp_path):
    """Both directions: the screen and the decision describe one node."""

    findings = _all_passing(_package(tmp_path)).findings
    with pytest.raises(EdgePackageRefused, match="disagree"):
        EdgeInspection(
            findings=findings,
            presence=EdgePresence.ABSENT,
            caveats=(UNSIGNED_CAVEAT,),
        )
    failing = (Finding("package_present", Evidence.FAILED, "nothing there"),) + findings[1:]
    with pytest.raises(EdgePackageRefused, match="verified-ready"):
        EdgeInspection(
            findings=failing,
            presence=EdgePresence.VERIFIED_READY,
            caveats=(UNSIGNED_CAVEAT,),
        )


# -- findings --------------------------------------------------------------


def test_a_finding_for_an_unknown_check_is_refused():
    with pytest.raises(EdgePackageRefused, match="five checks"):
        Finding("edge_is_fine", Evidence.PASSED, "reason")


def test_a_finding_with_no_reason_is_refused():
    with pytest.raises(EdgePackageRefused, match="no reason"):
        Finding("running", Evidence.PASSED, "   ")


@pytest.mark.parametrize("evidence", [Evidence.PASSED, Evidence.NOT_CHECKED])
def test_a_security_finding_that_did_not_fail_is_refused(evidence):
    """A check nobody ran has found nothing."""

    with pytest.raises(EdgePackageRefused, match="found nothing"):
        Finding("digest_matches", evidence, "reason", security=True)


def test_only_passed_counts_as_held():
    assert Finding("running", Evidence.PASSED, "r").held is True
    assert Finding("running", Evidence.FAILED, "r").held is False
    assert Finding("running", Evidence.NOT_CHECKED, "r").held is False


# -- no root configured ----------------------------------------------------


def test_an_unconfigured_node_reports_unknown_rather_than_absent():
    """Not configured and looked-for-and-missing are different facts."""

    inspection = inspect(None)
    assert inspection.presence is EdgePresence.UNKNOWN
    assert inspection.unchecked == CHECKS
    assert inspection.ready is False
    assert "not configured is not the same fact" in inspection.finding(
        "package_present"
    ).reason.lower()


# -- package_present -------------------------------------------------------


def test_an_empty_root_is_absent_and_not_a_security_finding(tmp_path):
    root = tmp_path / "edge"
    root.mkdir()
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.ABSENT
    assert inspection.security_findings == ()
    assert "deployment step" in inspection.finding("package_present").reason


def test_an_artifact_with_no_manifest_is_corrupt_not_absent(tmp_path):
    root = _package(tmp_path, write_manifest=False)
    assert inspect(root).presence is EdgePresence.CORRUPT


def test_a_manifest_with_no_artifact_is_corrupt_not_absent(tmp_path):
    root = _package(tmp_path, write_artifact=False)
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.CORRUPT
    assert "verifies nothing" in inspection.finding("package_present").reason


def test_a_manifest_that_is_not_json_is_corrupt(tmp_path):
    root = _package(tmp_path, manifest_text="{ truncated")
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.CORRUPT
    assert "reported rather than repaired" in inspection.finding("package_present").reason


def test_a_manifest_that_is_json_but_not_an_object_is_corrupt(tmp_path):
    root = _package(tmp_path, manifest_text="[1, 2, 3]")
    assert inspect(root).presence is EdgePresence.CORRUPT


@pytest.mark.parametrize("dropped", REQUIRED_MANIFEST_KEYS)
def test_a_manifest_missing_any_field_this_node_reads_is_corrupt(tmp_path, dropped):
    document = _manifest()
    head, _, tail = dropped.partition(".")
    if tail:
        document[head] = {k: v for k, v in document[head].items() if k != tail}
    else:
        document.pop(head)
    root = _package(tmp_path, manifest=document)
    assert inspect(root).presence is EdgePresence.CORRUPT


def test_a_manifest_in_another_contract_is_corrupt(tmp_path):
    root = _package(tmp_path, manifest=_manifest(contract="something/else/v9"))
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.CORRUPT
    assert "something/else/v9" in inspection.finding("package_present").reason


@pytest.mark.parametrize(
    "field,value",
    [("package", "azazel-edge-lite"), ("architecture", "<other>")],
)
def test_a_manifest_for_another_package_or_architecture_is_corrupt(tmp_path, field, value):
    value = OTHER if value == "<other>" else value
    root = _package(tmp_path, manifest=_manifest(**{field: value}))
    assert inspect(root).presence is EdgePresence.CORRUPT


# -- the CPU: this host, the manifest and the binary's ELF header (S-11) ---

#: The other reviewed CPU, from the one this test runs on.
OTHER = {"x86_64": "aarch64", "aarch64": "x86_64"}[PIN.architecture]


class _Uname:
    def __init__(self, machine: str) -> None:
        self.machine = machine


def _as_host(monkeypatch, machine: str) -> None:
    """Make the kernel report `machine`, so the whole host reading is exercised."""

    monkeypatch.setattr(edge_package.os, "uname", lambda: _Uname(machine))


def _cpu_package(root: Path, *, names: str, manifest_cpu: str, binary_cpu: str,
                 binary: bytes | None = None) -> Path:
    """A package named for `names`, whose manifest says `manifest_cpu` and whose
    archived binary is an ELF header of `binary_cpu`; the digests always agree."""

    write_package(
        root, binary=elf_stub(binary_cpu) if binary is None else binary, pin=PINS[names],
        manifest_overrides={"architecture": manifest_cpu,
                            "artifact": PINS[names].artifact_name},
    )
    return root


@pytest.mark.parametrize("cpu", ["x86_64", "aarch64"])
def test_each_cpus_own_package_passes_on_that_cpu(tmp_path, monkeypatch, cpu):
    _as_host(monkeypatch, cpu)
    root = _cpu_package(tmp_path / "edge", names=cpu, manifest_cpu=cpu, binary_cpu=cpu)
    inspection = inspect(root)
    for check in ("package_present", "version_matches", "digest_matches"):
        assert inspection.finding(check).evidence is Evidence.PASSED, inspection.finding(check)
    assert inspection.presence is not EdgePresence.CORRUPT


@pytest.mark.parametrize("cpu", ["x86_64", "aarch64"])
def test_a_package_renamed_to_this_cpu_is_refused_by_its_elf_header(tmp_path, monkeypatch, cpu):
    """The 2026-10-29 deviation: the other CPU's binary, named and described as this one."""

    other = {"x86_64": "aarch64", "aarch64": "x86_64"}[cpu]
    _as_host(monkeypatch, cpu)
    root = _cpu_package(tmp_path / "edge", names=cpu, manifest_cpu=cpu, binary_cpu=other)
    finding = inspect(root).finding("package_present")
    assert finding.evidence is Evidence.FAILED and finding.security
    assert f"says {other}" in finding.reason
    assert inspect(root).presence is EdgePresence.CORRUPT
    with pytest.raises(EdgePackageRefused):
        installed_package_digest(package_root=root)


def test_files_renamed_without_the_manifest_are_refused_by_the_manifest(tmp_path, monkeypatch):
    _as_host(monkeypatch, PIN.architecture)
    root = _cpu_package(tmp_path / "edge", names=PIN.architecture, manifest_cpu=OTHER,
                        binary_cpu=OTHER)
    finding = inspect(root).finding("package_present")
    assert finding.evidence is Evidence.FAILED
    assert f"{OTHER}" in finding.reason and inspect(root).presence is EdgePresence.CORRUPT


def test_another_cpus_package_is_refused_by_name_not_reported_absent(tmp_path, monkeypatch):
    _as_host(monkeypatch, PIN.architecture)
    root = _cpu_package(tmp_path / "edge", names=OTHER, manifest_cpu=OTHER, binary_cpu=OTHER)
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.CORRUPT
    reason = inspection.finding("package_present").reason
    assert f"is the {OTHER} one" in reason and PINS[PIN.architecture].artifact_name in reason


@pytest.mark.parametrize(
    "header",
    [
        pytest.param({"elf_class": 1}, id="32-bit"),
        pytest.param({"data": 2}, id="big-endian"),
        pytest.param({"machine": 243}, id="riscv"),
        pytest.param({"e_type": 1}, id="relocatable"),
    ],
)
def test_a_binary_that_is_no_pinned_cpus_is_refused(tmp_path, monkeypatch, header):
    _as_host(monkeypatch, PIN.architecture)
    root = _cpu_package(tmp_path / "edge", names=PIN.architecture, manifest_cpu=PIN.architecture,
                        binary_cpu=PIN.architecture,
                        binary=elf_stub(PIN.architecture, **header))
    finding = inspect(root).finding("package_present")
    assert finding.evidence is Evidence.FAILED and finding.security


def test_a_binary_that_is_not_elf_is_refused(tmp_path, monkeypatch):
    _as_host(monkeypatch, PIN.architecture)
    root = _cpu_package(tmp_path / "edge", names=PIN.architecture, manifest_cpu=PIN.architecture,
                        binary_cpu=PIN.architecture, binary=b"#!/bin/sh\nexit 0\n")
    finding = inspect(root).finding("package_present")
    assert finding.evidence is Evidence.FAILED and finding.security
    assert "not an ELF file" in finding.reason


def test_a_manifest_whose_elf_record_names_another_cpu_is_refused(tmp_path, monkeypatch):
    _as_host(monkeypatch, PIN.architecture)
    root = tmp_path / "edge"
    write_package(root, manifest_overrides={"elf": dict(ELF_IDENTITIES[OTHER])})
    assert inspect(root).finding("package_present").evidence is Evidence.FAILED


def test_a_manifest_naming_another_artifact_is_refused(tmp_path, monkeypatch):
    _as_host(monkeypatch, PIN.architecture)
    root = tmp_path / "edge"
    write_package(root, manifest_overrides={"artifact": PINS[OTHER].artifact_name})
    assert inspect(root).finding("package_present").evidence is Evidence.FAILED


def test_a_pin_for_another_cpu_than_the_host_is_refused(tmp_path, monkeypatch):
    _as_host(monkeypatch, PIN.architecture)
    root = _cpu_package(tmp_path / "edge", names=OTHER, manifest_cpu=OTHER, binary_cpu=OTHER)
    finding = inspect(root, pin=PINS[OTHER]).finding("package_present")
    assert finding.evidence is Evidence.FAILED
    with pytest.raises(EdgePackageRefused):
        installed_package_digest(package_root=root, pin=PINS[OTHER])


def test_a_named_cpu_verifies_that_cpus_package_on_any_host(tmp_path, monkeypatch):
    """The offline bundle's case: the medium is built where it is built."""

    _as_host(monkeypatch, PIN.architecture)
    root = _cpu_package(tmp_path / "edge", names=OTHER, manifest_cpu=OTHER, binary_cpu=OTHER)
    assert inspect(root, cpu=OTHER).finding("package_present").evidence is Evidence.PASSED
    swapped = _cpu_package(tmp_path / "swapped", names=OTHER, manifest_cpu=OTHER,
                           binary_cpu=PIN.architecture)
    assert inspect(swapped, cpu=OTHER).finding("package_present").security


@pytest.mark.parametrize("machine", ["riscv64", "armv7l", "i686", "amd64", ""])
def test_an_unpinned_host_cpu_checks_nothing_and_grants_nothing(tmp_path, monkeypatch, machine):
    _as_host(monkeypatch, machine)
    root = _cpu_package(tmp_path / "edge", names="x86_64", manifest_cpu="x86_64",
                        binary_cpu="x86_64")
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.UNKNOWN
    assert all(f.evidence is Evidence.NOT_CHECKED for f in inspection.findings)
    with pytest.raises(EdgePackageRefused):
        installed_package_digest(package_root=root)


def test_a_v1_manifest_is_still_read_and_its_cpu_still_comes_from_the_binary(tmp_path, monkeypatch):
    """Nexus before Edge: an installed v1 package keeps working, if its binary is right."""

    _as_host(monkeypatch, PIN.architecture)
    good = tmp_path / "good"
    write_package(good, manifest_overrides={"contract": "azazel-edge-core/package-manifest/v1"})
    assert inspect(good).finding("package_present").evidence is Evidence.PASSED
    # The D1 deviation as v1 packages carried it: the other CPU's binary.
    bad = tmp_path / "bad"
    write_package(bad, binary=elf_stub(OTHER),
                  manifest_overrides={"contract": "azazel-edge-core/package-manifest/v1"})
    assert inspect(bad).finding("package_present").security
    other = tmp_path / "other"
    write_package(other, manifest_overrides={"contract": "azazel-edge-core/package-manifest/v3"})
    assert inspect(other).finding("package_present").evidence is Evidence.FAILED


def _tar(members) -> bytes:
    import gzip
    import io
    import tarfile

    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                info.type = {"symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE,
                             "directory": tarfile.DIRTYPE, "fifo": tarfile.FIFOTYPE}[kind]
                info.linkname = data
                tar.addfile(info)
    return gzip.compress(raw.getvalue(), mtime=0)


def _raw_package(root: Path, artifact: bytes) -> Path:
    """`artifact` as the host CPU's package, with a manifest whose digest matches it."""

    root.mkdir(parents=True)
    (root / PIN.artifact_name).write_bytes(artifact)
    manifest = _manifest(digest="sha256:" + hashlib.sha256(artifact).hexdigest())
    (root / PIN.manifest_name).write_text(json.dumps(manifest), encoding="utf-8")
    return root


@pytest.mark.parametrize("members", [
    pytest.param([("bin/azazel-edge-core", "<host>", "file"), ("bin/azazel-edge-core", "<other>", "file")],
                 id="same-name-twice"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"), ("./bin/azazel-edge-core", "<other>", "file")],
                 id="dot-slash-duplicate"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"), ("bin//azazel-edge-core", "<other>", "file")],
                 id="double-slash-duplicate"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"), ("bin/azazel-edge-core", "/usr/bin/true", "symlink")],
                 id="later-symlink"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"), ("bin/azazel-edge-core", "config/x", "hardlink")],
                 id="later-hardlink"),
    pytest.param([("bin", "/usr/bin", "symlink"), ("bin/azazel-edge-core", "<host>", "file")],
                 id="bin-is-a-link"),
    pytest.param([("bin/azazel-edge-core", "<other>", "file"), ("bin/azazel-edge-core", "<host>", "file")],
                 id="other-then-host"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"), ("alias", "bin", "symlink"),
                  ("alias/azazel-edge-core", "<other>", "file")], id="symlink-alias-overwrite"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"),
                  ("alias", "bin/azazel-edge-core", "hardlink")], id="unrelated-hardlink"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"),
                  ("unexpected", "<other>", "file")], id="unlisted-file"),
    pytest.param([("/bin/azazel-edge-core", "<host>", "file")], id="absolute-path"),
    pytest.param([("x/../bin/azazel-edge-core", "<host>", "file")], id="parent-segment"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"),
                  (PIN.manifest_name, "<host>", "file")], id="manifest-overwrite"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"),
                  ("bin", "", "directory"), ("./bin/", "", "directory")], id="duplicate-directory"),
    pytest.param([("bin/azazel-edge-core", "<host>", "file"),
                  ("unexpected", "", "fifo")], id="special-file"),
])
def test_an_archive_whose_binary_is_not_one_regular_member_is_refused(tmp_path, monkeypatch, members):
    """R391-02: the header read must be the file extraction leaves behind."""

    _as_host(monkeypatch, PIN.architecture)
    stubs = {"<host>": elf_stub(PIN.architecture), "<other>": elf_stub(OTHER)}
    archive_bytes = _tar([(name, stubs.get(data, data) if kind == "file" else data, kind)
                          for name, data, kind in members]
                         + [("config/redirect_policy.yaml", POLICY, "file")])
    root = _raw_package(tmp_path / "edge", archive_bytes)
    finding = inspect(root).finding("package_present")
    assert finding.evidence is Evidence.FAILED and finding.security
    with pytest.raises(EdgePackageRefused):
        installed_package_digest(package_root=root)
    with pytest.raises(EdgePackageRefused):
        edge_package._archive_components(archive_bytes)


def test_normalised_payload_paths_and_optional_parent_directories_are_accepted(tmp_path):
    artifact = _tar([("./bin/", "", "directory"), ("config", "", "directory"),
                     ("./bin//azazel-edge-core", elf_stub(), "file"),
                     ("config/./redirect_policy.yaml", POLICY, "file")])
    root = _raw_package(tmp_path / "edge", artifact)
    assert inspect(root).finding("package_present").held
    assert installed_package_digest(package_root=root) == "sha256:" + hashlib.sha256(artifact).hexdigest()
    assert edge_package._archive_components(artifact) == {
        "bin/azazel-edge-core": "sha256:" + hashlib.sha256(elf_stub()).hexdigest(),
        "config/redirect_policy.yaml": "sha256:" + hashlib.sha256(POLICY).hexdigest(),
    }


def test_the_digest_and_the_elf_are_judged_on_one_read(tmp_path, monkeypatch):
    """R391-01: a read that saw a half-written archive is not made good by a later one.

    The archive on disk is complete and carries the other CPU's binary; the
    first read returns it truncated. Before, the ELF check was skipped on the
    mismatch and the digest re-read the finished file and passed.
    """

    _as_host(monkeypatch, PIN.architecture)
    root = tmp_path / "edge"
    write_package(root, binary=elf_stub(OTHER))
    real = edge_package.os.fdopen
    reads = []

    def half_written(fd, *args, **kwargs):
        stream = real(fd, *args, **kwargs)
        if not reads:
            reads.append(1)
            data = stream.read()
            stream.close()
            import io

            return io.BytesIO(data[: len(data) // 2])
        return stream

    monkeypatch.setattr(edge_package.os, "fdopen", half_written)
    inspection = inspect(root)
    assert inspection.finding("digest_matches").evidence is not Evidence.PASSED
    assert not inspection.ready
    assert inspect(root).finding("package_present").security  # read whole: the binary is refused


def test_an_unreadable_first_read_is_not_made_good_by_a_later_one(tmp_path, monkeypatch):
    _as_host(monkeypatch, PIN.architecture)
    root = tmp_path / "edge"
    write_package(root, binary=elf_stub(OTHER))
    real = edge_package.os.open
    state = {"failed": False}

    def fail_once(path, flags, *args, **kwargs):
        if not state["failed"] and str(path).endswith(PIN.artifact_name):
            state["failed"] = True
            raise PermissionError("not yet")
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(edge_package.os, "open", fail_once)
    inspection = inspect(root)
    assert inspection.finding("digest_matches").evidence is Evidence.NOT_CHECKED
    assert not inspection.ready


def test_the_elf_reader_names_each_pinned_cpu_and_nothing_else():
    assert elf_architecture(elf_stub("x86_64")) == "x86_64"
    assert elf_architecture(elf_stub("aarch64")) == "aarch64"
    assert elf_architecture(elf_stub("x86_64", e_type=2)) == "x86_64"
    for bad in (elf_stub("x86_64", machine=3), elf_stub("aarch64", data=2), elf_stub("x86_64", elf_class=1),
                elf_stub("x86_64")[:23], b"\x7fELF" + bytes(60), b"MZ" + bytes(62),
                elf_stub("x86_64")[:6] + b"\x00" + elf_stub("x86_64")[7:]):
        with pytest.raises(EdgePackageRefused):
            elf_architecture(bad)


def test_a_manifest_declaring_another_health_contract_is_corrupt(tmp_path):
    root = _package(tmp_path, manifest=_manifest(health={"contract": "health/v2"}))
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.CORRUPT
    assert "health/v2" in inspection.finding("package_present").reason


def test_a_manifest_claiming_to_be_signed_is_refused_as_a_security_finding(tmp_path):
    """A claim of authenticity this node cannot check is worse than none.

    An absent claim denies reliance. A claim nothing verifies invites it.
    """

    root = _package(tmp_path, manifest=_manifest(signed=True))
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.CORRUPT
    finding = inspection.finding("package_present")
    assert finding.security is True
    assert "cannot check" in finding.reason
    assert inspection.ready is False


@pytest.mark.parametrize(
    "posture",
    [
        {"observe_only": False, "enforcement": False},
        {"observe_only": True, "enforcement": True},
    ],
)
def test_a_package_declaring_an_enforcing_posture_is_refused(tmp_path, posture):
    """Nexus accepts no Edge package that says it enforces."""

    root = _package(tmp_path, manifest=_manifest(posture=posture))
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.CORRUPT
    assert inspection.finding("package_present").security is True


def test_a_failed_package_check_leaves_the_rest_not_checked_rather_than_failed(tmp_path):
    """Four failures nobody attempted would be four faults nobody has."""

    root = tmp_path / "edge"
    root.mkdir()
    inspection = inspect(root)
    assert inspection.unchecked == CHECKS[1:]
    assert inspection.finding("package_present").evidence is Evidence.FAILED


# -- version_matches -------------------------------------------------------


def test_a_version_that_is_not_the_pinned_one_fails_on_its_own(tmp_path):
    root = _package(tmp_path, manifest=_manifest(version="0.2.0"))
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.VERSION_MISMATCH
    assert inspection.finding("package_present").held is True
    assert inspection.finding("version_matches").evidence is Evidence.FAILED
    assert "0.2.0" in inspection.finding("version_matches").reason


def test_a_version_mismatch_is_not_a_security_finding(tmp_path):
    root = _package(tmp_path, manifest=_manifest(version="0.2.0"))
    assert inspect(root).security_findings == ()


# -- digest_matches --------------------------------------------------------


def test_a_digest_is_re_derived_from_the_artifact_on_disk(tmp_path):
    root = _package(tmp_path, payload=b"one")
    (root / PIN.artifact_name).write_bytes(b"two")
    inspection = inspect(root)
    assert inspection.presence is EdgePresence.DIGEST_MISMATCH
    assert inspection.finding("digest_matches").evidence is Evidence.FAILED


def test_a_digest_mismatch_is_a_security_finding_and_is_not_repaired(tmp_path):
    root = _package(tmp_path, digest="sha256:" + "0" * 64)
    before = (root / PIN.manifest_name).read_bytes()
    inspection = inspect(root)
    finding = inspection.finding("digest_matches")
    assert finding.security is True
    assert inspection.security_findings == (finding,)
    assert (root / PIN.manifest_name).read_bytes() == before, (
        "the inspection rewrote the manifest; a verifier that repairs is a "
        "verifier that destroys the evidence"
    )


def test_a_matching_digest_says_it_is_integrity_and_not_authenticity(tmp_path):
    reason = _all_passing(_package(tmp_path)).finding("digest_matches").reason
    assert "not authenticity" in reason


def test_an_unreadable_artifact_is_not_checked_rather_than_mismatched(tmp_path):
    """"We could not read it" is not "it does not match"."""

    root = _package(tmp_path)
    artifact = root / PIN.artifact_name
    artifact.unlink()
    artifact.mkdir()  # a directory where a file is expected
    inspection = inspect(root)
    assert inspection.finding("digest_matches").evidence is Evidence.NOT_CHECKED
    assert inspection.security_findings == ()


# -- health_endpoint_healthy ----------------------------------------------


def test_no_probe_is_the_default_and_reports_not_checked(tmp_path):
    inspection = inspect(_package(tmp_path))
    finding = inspection.finding("health_endpoint_healthy")
    assert finding.evidence is Evidence.NOT_CHECKED
    assert "Nobody looked" in finding.reason
    assert no_health_probe() is None


def test_a_probe_that_could_not_run_is_not_checked_rather_than_unhealthy(tmp_path):
    root = _package(tmp_path)
    inspection = inspect(
        root, health=lambda: HealthAnswer(exit_code=None, stdout="", reason="no such file")
    )
    finding = inspection.finding("health_endpoint_healthy")
    assert finding.evidence is Evidence.NOT_CHECKED
    assert "no such file" in finding.reason


def test_a_non_zero_exit_is_unhealthy(tmp_path):
    root = _package(tmp_path)
    inspection = inspect(
        root, health=lambda: HealthAnswer(exit_code=1, stdout=_report()), running=lambda: True
    )
    assert inspection.presence is EdgePresence.UNHEALTHY


def test_exit_zero_with_output_that_is_not_json_is_unhealthy(tmp_path):
    finding = _health_finding(tmp_path, "<html>gateway</html>", 0)
    assert finding.evidence is Evidence.FAILED
    assert "not the contract" in finding.reason


def test_exit_zero_with_json_that_is_not_an_object_is_unhealthy(tmp_path):
    assert _health_finding(tmp_path, "[]", 0).evidence is Evidence.FAILED


@pytest.mark.parametrize("dropped", REQUIRED_HEALTH_KEYS)
def test_a_health_report_missing_any_field_this_node_reads_is_unhealthy(tmp_path, dropped):
    report = json.loads(_report())
    report.pop(dropped)
    assert _health_finding(tmp_path, json.dumps(report), 0).evidence is Evidence.FAILED


def test_a_health_report_in_another_dialect_is_unhealthy(tmp_path):
    finding = _health_finding(tmp_path, _report(contract="edge/health/v9"), 0)
    assert finding.evidence is Evidence.FAILED
    assert "unknown dialect" in finding.reason


def test_a_health_report_saying_unhealthy_is_unhealthy(tmp_path):
    finding = _health_finding(tmp_path, _report(status="unhealthy"), 0)
    assert finding.evidence is Evidence.FAILED
    assert "unhealthy" in finding.reason


def test_a_healthy_report_from_another_version_is_a_security_finding(tmp_path):
    """The binary that answered is not the one the manifest describes."""

    finding = _health_finding(tmp_path, _report(version="0.9.9"), 0)
    assert finding.evidence is Evidence.FAILED
    assert finding.security is True


def test_all_four_conditions_together_are_what_passes(tmp_path):
    finding = _health_finding(tmp_path, _report(), 0)
    assert finding.evidence is Evidence.PASSED
    assert "All four conditions" in finding.reason


# -- running ---------------------------------------------------------------


def test_running_is_not_checked_by_default_and_names_the_gate(tmp_path):
    root = _package(tmp_path)
    inspection = inspect(
        root, health=lambda: HealthAnswer(exit_code=0, stdout=_report())
    )
    finding = inspection.finding("running")
    assert finding.evidence is Evidence.NOT_CHECKED
    assert "HG-01" in finding.reason
    assert no_running_probe() is None


def test_a_healthy_answer_does_not_fill_in_the_running_check(tmp_path):
    """One-shot health says nothing about a daemon, and Edge's manifest says so."""

    root = _package(tmp_path)
    inspection = inspect(
        root, health=lambda: HealthAnswer(exit_code=0, stdout=_report())
    )
    assert inspection.finding("health_endpoint_healthy").held is True
    assert inspection.finding("running").held is False
    assert inspection.ready is False


def test_a_probe_reporting_not_running_fails_rather_than_not_checked(tmp_path):
    root = _package(tmp_path)
    inspection = inspect(
        root,
        health=lambda: HealthAnswer(exit_code=0, stdout=_report()),
        running=lambda: False,
    )
    assert inspection.presence is EdgePresence.NOT_RUNNING
    assert inspection.finding("running").evidence is Evidence.FAILED


# -- the leading word ------------------------------------------------------


def test_the_leading_word_names_the_earliest_failure_not_the_last(tmp_path):
    """A digest mismatch must not be buried under a consequence found later."""

    root = _package(tmp_path, digest="sha256:" + "0" * 64)
    inspection = inspect(
        root,
        health=lambda: HealthAnswer(exit_code=0, stdout=_report(status="unhealthy")),
        running=lambda: False,
    )
    assert inspection.presence is EdgePresence.DIGEST_MISMATCH
    assert inspection.security_findings != ()


@pytest.mark.parametrize(
    "check,word",
    [
        ("package_present", EdgePresence.ABSENT),
        ("version_matches", EdgePresence.VERSION_MISMATCH),
        ("digest_matches", EdgePresence.DIGEST_MISMATCH),
        ("health_endpoint_healthy", EdgePresence.UNHEALTHY),
        ("running", EdgePresence.NOT_RUNNING),
    ],
)
def test_each_check_failing_alone_produces_its_own_word(check, word):
    findings = tuple(
        Finding(
            name,
            Evidence.FAILED if name == check else Evidence.PASSED,
            "held" if name != check else "did not hold",
        )
        for name in CHECKS
    )
    assert presence_of(findings) is word


def test_a_check_nobody_ran_leads_with_unknown_rather_than_a_failure_word():
    findings = tuple(
        Finding(
            name,
            Evidence.NOT_CHECKED if name == "running" else Evidence.PASSED,
            "reason",
        )
        for name in CHECKS
    )
    assert presence_of(findings) is EdgePresence.UNKNOWN


# -- what the state hands the activation decision --------------------------


def test_not_checked_becomes_false_in_the_baseline_state(tmp_path):
    """Unknown never grants, and the reason stays in the finding."""

    state = inspect(_package(tmp_path)).state()
    assert state == EdgeBaselineState(True, True, True, False, False)
    assert state.ready is False
    assert "health_endpoint_healthy" in state.missing()


def test_this_repository_cannot_reach_baseline_ready_on_its_own(tmp_path):
    """Stated as a test, because it is a property of the shipped node.

    No runner is shipped for either probe (the package may not import
    `subprocess`), so both are `not-checked` and `ready` is unreachable
    without a deployment that crosses that boundary -- Nexus#72.
    """

    assert inspect(_package(tmp_path)).ready is False


# -- static guards ---------------------------------------------------------


def test_the_verifier_writes_nothing():
    """A verifier that repairs is a verifier that destroys the evidence."""

    module = ROOT / "src" / "azazel_nexus" / "edge_package.py"
    tree = ast.parse(module.read_text(encoding="utf-8"))
    forbidden = {"write_text", "write_bytes", "mkdir", "unlink", "rmdir", "replace", "rename", "chmod"}
    offenders = [
        f"{node.func.attr}:{node.lineno}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in forbidden
    ]
    assert offenders == [], f"{offenders} would change what is being verified"
    assert forbidden, "a vacuous name set would pass over any module"


def test_the_verifier_runs_no_process():
    """The boundary in `test_boundary_static.py`, asserted where it matters.

    File descriptor operations protect probe reads and (#206 P5) the no-follow
    reads of the extracted components; `uname` reads the kernel's machine name
    for the host's CPU (S-11). None may execute a process.
    """

    module = ROOT / "src" / "azazel_nexus" / "edge_package.py"
    tree = ast.parse(module.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert "subprocess" not in imported
    os_calls = {
        node.func.attr for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name) and node.func.value.id == "os"
    }
    assert os_calls <= {"open", "fdopen", "fstat", "read", "close", "uname"}


def test_nothing_reads_the_startup_block_of_an_edge_manifest():
    """#44's last criterion, held mechanically rather than in prose.

    Edge's manifest carries `startup.command` and `startup.observe_only_env`.
    Nexus does not read either. A consumer that read a command would be one
    step from running it, and the acceptance criterion this closes is that
    **no network-configuration path exists** on this node.

    The rest of that argument is import-level and lives in
    `test_boundary_static.py`: with no `socket` and no `subprocess`, there is
    nothing here that could carry out a startup instruction even if it read
    one. This test covers the half that guard cannot see -- a field read now
    and acted on later.
    """

    read_here = {key.split(".")[0] for key in REQUIRED_MANIFEST_KEYS}
    assert "startup" not in read_here

    module = ROOT / "src" / "azazel_nexus" / "edge_package.py"
    source = module.read_text(encoding="utf-8")
    body = "\n".join(
        line for line in source.splitlines() if not line.lstrip().startswith("#")
    )
    # The docstring names the fields to explain why they are not read, so the
    # search is for a *lookup*, not for the words.
    for field in ("startup.command", "startup.observe_only_env", "observe_only_env"):
        assert f'"{field}"' not in body, (
            f"{field} is read from the Edge manifest; a startup instruction "
            "this node reads is a startup instruction this node may one day act on"
        )
    assert '"posture.observe_only"' in body, (
        "a vacuous scan: no manifest field is looked up at all, so the "
        "assertions above would pass over an empty module"
    )


# -- the probe's result, read and never trusted further --------------------
#
# Nexus#72. `az-edge-probed` supplies `health_endpoint_healthy` and `running`
# and nothing else: package, version and digest stay derived here, from the
# files, on every read. These hold the three ways a result supplies nothing
# and the one way it supplies something.


BOOT = "0f0e0d0c-0b0a-4908-8706-050403020100"
OTHER_BOOT = "11111111-2222-4333-8444-555555555555"


def _boot_file(tmp_path, value=BOOT + "\n", name="boot_id"):
    path = tmp_path / name
    path.write_text(value, encoding="ascii")
    path.chmod(0o444)
    return path


def _result(**overrides) -> ProbeResult:
    fields = {
        "contract": PROBE_CONTRACT,
        "boot_id": BOOT,
        "observed_at": "2026-09-21T03:00:00Z",
        "ttl_seconds": 300,
        "package_version": PIN.version,
        "package_digest": "sha256:" + "ab" * 32,
        "health": Evidence.PASSED,
        "health_reason": "all four conditions held",
        "running": Evidence.PASSED,
        "running_reason": "the unit is active/running",
    }
    fields.update(overrides)
    return ProbeResult(**fields)


def _digest_of(tmp_path, payload=GOOD_ARCHIVE) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def test_a_fresh_matching_result_supplies_both_findings(tmp_path):
    root = _package(tmp_path)
    inspection = inspect(
        root,
        probe=_result(package_digest=_digest_of(tmp_path)),
        now="2026-09-21T03:01:00Z", boot_id=BOOT,
    )
    assert inspection.ready is True
    assert inspection.presence is EdgePresence.VERIFIED_READY
    assert "az-edge-probed at 2026-09-21T03:00:00Z" in inspection.finding("running").reason


def test_a_result_about_another_version_supplies_nothing(tmp_path):
    root = _package(tmp_path)
    inspection = inspect(
        root,
        probe=_result(package_version="9.9.9", package_digest=_digest_of(tmp_path)),
        now="2026-09-21T03:01:00Z", boot_id=BOOT,
    )
    assert inspection.unchecked == ("health_endpoint_healthy", "running")
    assert "A result about a different package" in inspection.finding("running").reason


def test_a_result_about_another_digest_supplies_nothing(tmp_path):
    root = _package(tmp_path)
    inspection = inspect(
        root,
        probe=_result(package_digest="sha256:" + "0" * 64),
        now="2026-09-21T03:01:00Z", boot_id=BOOT,
    )
    assert inspection.unchecked == ("health_endpoint_healthy", "running")


def test_a_stale_result_supplies_nothing_and_is_not_a_failure(tmp_path):
    """An operator sent to restart a healthy Edge is an operator doing harm."""

    root = _package(tmp_path)
    inspection = inspect(
        root,
        probe=_result(package_digest=_digest_of(tmp_path)),
        now="2026-09-21T03:06:00Z", boot_id=BOOT,
    )
    assert inspection.unchecked == ("health_endpoint_healthy", "running")
    assert inspection.finding("running").evidence is not Evidence.FAILED
    assert "stale" in inspection.finding("running").reason
    assert inspection.ready is False


def test_the_boundary_of_freshness_is_the_ttl(tmp_path):
    root = _package(tmp_path)
    probe = _result(package_digest=_digest_of(tmp_path))
    assert probe.expires_at() == "2026-09-21T03:05:00Z"
    assert inspect(root, probe=probe, now="2026-09-21T03:04:59Z", boot_id=BOOT).ready is True
    assert inspect(root, probe=probe, now="2026-09-21T03:05:00Z", boot_id=BOOT).ready is False


def test_a_result_agreeing_with_a_tampered_manifest_supplies_nothing(tmp_path):
    """Agreement between two suspect things is not evidence about either."""

    root = _package(tmp_path, digest="sha256:" + "0" * 64)
    inspection = inspect(
        root,
        probe=_result(package_digest="sha256:" + "0" * 64),
        now="2026-09-21T03:01:00Z", boot_id=BOOT,
    )
    assert inspection.presence is EdgePresence.DIGEST_MISMATCH
    assert inspection.unchecked == ("health_endpoint_healthy", "running")


def test_a_probe_result_can_only_withhold_never_invent_a_package(tmp_path):
    """The reason the probe is trusted with only two of the five checks."""

    empty = tmp_path / "edge"
    empty.mkdir()
    inspection = inspect(
        empty,
        probe=_result(package_digest="sha256:" + "0" * 64),
        now="2026-09-21T03:01:00Z", boot_id=BOOT,
    )
    assert inspection.presence is EdgePresence.ABSENT
    assert inspection.ready is False


def test_a_probe_result_and_a_callable_together_are_refused(tmp_path):
    with pytest.raises(EdgePackageRefused, match="one source too many"):
        inspect(
            _package(tmp_path),
            probe=_result(),
            now="2026-09-21T03:01:00Z", boot_id=BOOT,
            running=lambda: True,
        )


def test_a_probe_result_with_no_instant_is_refused(tmp_path):
    """An answer with no age is an answer that never goes stale."""

    with pytest.raises(EdgePackageRefused, match="never goes stale"):
        inspect(_package(tmp_path), probe=_result())


def test_a_failed_probe_verdict_is_carried_through_with_its_reason(tmp_path):
    root = _package(tmp_path)
    inspection = inspect(
        root,
        probe=_result(
            package_digest=_digest_of(tmp_path),
            running=Evidence.FAILED,
            running_reason="the unit is inactive/dead, which is not running",
        ),
        now="2026-09-21T03:01:00Z", boot_id=BOOT,
    )
    assert inspection.presence is EdgePresence.NOT_RUNNING
    assert "inactive/dead" in inspection.finding("running").reason


def test_a_probe_security_finding_survives_into_the_inspection(tmp_path):
    root = _package(tmp_path)
    inspection = inspect(
        root,
        probe=_result(
            package_digest=_digest_of(tmp_path),
            health=Evidence.FAILED,
            health_reason="the health report is from version 9.9.9",
            health_security=True,
        ),
        now="2026-09-21T03:01:00Z", boot_id=BOOT,
    )
    assert inspection.security_findings != ()
    assert inspection.presence is EdgePresence.UNHEALTHY


# -- parsing the state file ------------------------------------------------


def test_a_result_in_another_contract_is_refused():
    with pytest.raises(EdgePackageRefused, match="declares contract"):
        _result(contract="something/else/v1")


@pytest.mark.parametrize("ttl", [0, -1, 3601, True, "300"])
def test_an_unbounded_or_absurd_ttl_is_refused(ttl):
    with pytest.raises(EdgePackageRefused):
        _result(ttl_seconds=ttl)


def test_a_result_with_no_reason_is_refused():
    with pytest.raises(EdgePackageRefused, match="reads as agreement"):
        _result(running_reason="   ")


def test_a_security_finding_on_a_check_nobody_ran_is_refused():
    with pytest.raises(EdgePackageRefused, match="found nothing"):
        _result(health=Evidence.NOT_CHECKED, health_security=True)


def test_an_instant_with_no_time_zone_is_refused():
    with pytest.raises(EdgePackageRefused, match="time zone"):
        _result(observed_at="2026-09-21T03:00:00")


def test_a_state_file_larger_than_the_ceiling_is_refused():
    """A reader with no ceiling has its memory decided by whatever wrote it."""

    with pytest.raises(EdgePackageRefused, match="larger than"):
        parse_probe_result("x" * 20000)


@pytest.mark.parametrize("text", ["not json", "[]", "{}"])
def test_a_state_file_that_is_not_a_result_is_refused(text):
    with pytest.raises(EdgePackageRefused):
        parse_probe_result(text)


def test_an_unknown_evidence_word_is_refused():
    document = json.loads(json.dumps(_result(package_digest="d").as_event()))
    document["running"] = "probably"
    with pytest.raises(EdgePackageRefused, match="unknown evidence"):
        parse_probe_result(json.dumps(document))


def test_an_absent_state_file_is_none_rather_than_an_error(tmp_path):
    """A node where the probe has never run is not a node with a broken probe."""

    assert load_probe_result(tmp_path / "nothing.json") is None


def test_a_state_file_that_exists_and_is_garbage_raises(tmp_path):
    """Something wrote it; ignoring that would hide the one case worth seeing."""

    path = tmp_path / "edge-probe.json"
    path.write_text("{ truncated", encoding="utf-8")
    with pytest.raises(EdgePackageRefused):
        load_probe_result(path)


def test_a_result_round_trips_through_its_own_event(tmp_path):
    original = _result(package_digest=_digest_of(tmp_path))
    assert parse_probe_result(json.dumps(original.as_event())) == original


def test_a_probe_that_checked_nothing_may_omit_the_package_digest():
    """No package on the node: nothing checked, nothing claimed, no refusal noise."""
    result = _result(package_digest="", health=Evidence.NOT_CHECKED,
                     running=Evidence.NOT_CHECKED)
    assert result.package_digest == ""


@pytest.mark.parametrize("checked", ["health", "running"])
@pytest.mark.parametrize("value", [Evidence.PASSED, Evidence.FAILED])
def test_a_checked_outcome_must_name_its_package(checked, value):
    with pytest.raises(EdgePackageRefused, match="package_digest"):
        _result(package_digest="", **{checked: value})


@pytest.mark.parametrize("case", ["fresh", "stale", "digest", "version", "missing", "unreadable", "malformed", "inspection_error"])
def test_installed_activation_producer(tmp_path, monkeypatch, case):
    from azazel_nexus import edge_package

    root = _package(tmp_path)
    state_path = tmp_path / "probe.json"
    result = _result(package_digest=_digest_of(tmp_path), running=Evidence.FAILED)
    if case == "version":
        result = _result(package_version="different", package_digest=_digest_of(tmp_path))
    state_path.write_text(json.dumps(result.as_event()), encoding="utf-8")
    # Retain the real file reader, substituting only the fixed path for this test.
    read_probe = edge_package.load_probe_result
    monkeypatch.setattr(edge_package, "load_probe_result", lambda path: read_probe(path, owner_uid=os.geteuid()))
    read_boot = edge_package.read_current_boot_id
    monkeypatch.setattr(edge_package, "read_current_boot_id",
                        lambda path: read_boot(path, owner_uid=os.geteuid()))
    boot_path = _boot_file(tmp_path)
    now = "2026-09-21T03:01:00Z"
    if case == "stale":
        now = "2026-09-21T03:05:00Z"
    elif case == "digest":
        (root / PIN.artifact_name).write_bytes(b"tampered")
        finding = inspect(root).finding("digest_matches")
        assert finding.security
        assert "security finding" in finding.reason
    elif case == "missing":
        state_path.unlink()
    elif case == "malformed":
        state_path.write_text("{broken", encoding="utf-8")
    elif case == "unreadable":
        def unreadable(path):
            raise PermissionError("probe unreadable")
        monkeypatch.setattr(edge_package, "load_probe_result", unreadable)
    elif case == "inspection_error":
        def broken_inspection(*args, **kwargs):
            raise OSError("package unreadable")
        monkeypatch.setattr(edge_package, "inspect", broken_inspection)
    state = edge_package.installed_baseline_state(
        now=now, package_root=root, probe_path=state_path, boot_id_path=boot_path,
    )
    if case == "fresh":
        assert state.observed_at == result.observed_at
        assert state.package_version == result.package_version
        assert state.package_digest == result.package_digest
    assert state.launchable is (case == "fresh")
    assert not state.ready
    assert not state.running
    if case == "digest":
        assert "digest_matches" in state.missing_for_launch()
    if case in {"stale", "version", "missing", "unreadable", "malformed"}:
        assert state.missing_for_launch() == ("health_endpoint_healthy",)
    if case == "inspection_error":
        assert state == EdgeBaselineState(False, False, False, False, False)


    # Exercise the real lease-bearing runtime call with this installed evidence,
    # rather than proving the loader and admission only in isolation.
    from azazel_nexus.activation import ActivationLease, CORE_UNITS
    from azazel_nexus.audit import AuditLedger
    from azazel_nexus.generation import GenerationStore
    from azazel_nexus_runtime.activated import ActivationDaemon
    from azazel_nexus_runtime.units import RecordingUnitManager

    monkeypatch.setattr(
        "azazel_nexus_runtime.activated.installed_baseline_state",
        lambda *, now: edge_package.installed_baseline_state(
            now=now, package_root=root, probe_path=state_path, boot_id_path=boot_path,
        ),
    )
    definition = next(d for d in CORE_UNITS if d.name == "azazel-edge-core.service")
    store = GenerationStore(tmp_path / "generations")
    generation = store.create(
        {"config": b"observe-only"}, created_at=now,
        commissioning_digest="sha256:" + "0" * 64,
    )
    daemon = ActivationDaemon(
        generations=store, ledger=AuditLedger(tmp_path / "activation.jsonl"),
        manager=RecordingUnitManager([definition.name]), definitions=(definition,),
    )
    outcome = daemon.activate(
        now=now, actor="operator", wired=(),
        lease=ActivationLease(
            granted_by="operator", granted_at="2026-09-21T03:00:00Z",
            expires_at="2026-09-21T04:00:00Z", generation_digest=generation.digest,
        ),
    )
    assert outcome.verdicts[0].granted is (case == "fresh")
    assert not outcome.edge_baseline_ready
    if case == "digest":
        assert "digest_matches" in outcome.verdicts[0].reason


@pytest.mark.parametrize("seconds, fresh", [(5, True), (6, False)])
def test_future_probe_is_not_evidence_beyond_clock_skew(tmp_path, seconds, fresh):
    root = _package(tmp_path)
    result = _result(package_digest=_digest_of(tmp_path),
                     observed_at=f"2026-09-21T03:00:0{seconds}Z")
    now = "2026-09-21T03:00:00Z"
    assert result.fresh_at(now) is fresh
    inspection = inspect(root, probe=result, now=now, boot_id=BOOT)
    if not fresh:
        for check in ("health_endpoint_healthy", "running"):
            finding = inspection.finding(check)
            assert finding.evidence is Evidence.NOT_CHECKED
            assert finding.reason == (
                "the probe observed_at is more than 5 seconds in the future; not checked"
            )


def test_probe_reader_refuses_symlink(tmp_path):
    target = tmp_path / "probe.json"
    target.write_text(json.dumps(_result().as_event()), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(EdgePackageRefused, match="could not be read"):
        load_probe_result(link, owner_uid=os.geteuid())


@pytest.mark.parametrize("unsafe", ["owner", "mode"])
def test_probe_reader_refuses_unsafe_file(tmp_path, unsafe):
    path = tmp_path / "probe.json"
    path.write_text(json.dumps(_result().as_event()), encoding="utf-8")
    if unsafe == "mode":
        path.chmod(0o666)
    if unsafe == "owner" and os.geteuid() == 0:
        pytest.skip("root is an allowed probe owner")
    with pytest.raises(EdgePackageRefused, match="unsafe ownership or mode"):
        load_probe_result(path, owner_uid=os.geteuid() + 1 if unsafe == "owner" else os.geteuid())


# -- probe contract v2: a result is bound to the boot it was observed in -----
#
# #206 P5. The boot-time preflight runs moments before the activation pass, so
# a result written just before a reboot would still be inside its TTL after
# it. The TTL alone cannot tell the two boots apart; the boot id does.


def test_a_fresh_result_from_this_boot_supplies_both_findings(tmp_path):
    root = _package(tmp_path)
    probe = _result(package_digest=_digest_of(tmp_path))
    assert probe.from_boot(BOOT)
    inspection = inspect(root, probe=probe, now="2026-09-21T03:01:00Z", boot_id=BOOT)
    assert inspection.ready is True


def test_a_fresh_result_from_another_boot_is_stale_not_failed(tmp_path):
    root = _package(tmp_path)
    probe = _result(package_digest=_digest_of(tmp_path))
    inspection = inspect(root, probe=probe, now="2026-09-21T03:01:00Z",
                         boot_id=OTHER_BOOT)
    assert inspection.unchecked == ("health_endpoint_healthy", "running")
    for check in ("health_endpoint_healthy", "running"):
        finding = inspection.finding(check)
        assert finding.evidence is Evidence.NOT_CHECKED
        assert finding.reason.startswith("stale: from another boot")
    assert inspection.ready is False
    # Package, version and digest are still derived from the files.
    state = inspection.state()
    assert state.launchable is False
    assert state.package_present and state.version_matches and state.digest_matches


@pytest.mark.parametrize("current", [None, "", "not-a-boot", BOOT.upper()])
def test_an_unknown_current_boot_makes_every_result_stale(tmp_path, current):
    root = _package(tmp_path)
    inspection = inspect(root, probe=_result(package_digest=_digest_of(tmp_path)),
                         now="2026-09-21T03:01:00Z", boot_id=current)
    assert inspection.unchecked == ("health_endpoint_healthy", "running")
    assert inspection.finding("running").reason.startswith(
        "stale: this boot's id could not be read")


def test_a_v1_result_parses_and_is_always_stale(tmp_path):
    """v1 named no boot, so it cannot be shown to be from this one."""

    root = _package(tmp_path)
    document = _result(package_digest=_digest_of(tmp_path)).as_event()
    document["contract"] = PROBE_CONTRACT_V1
    del document["boot_id"]
    legacy = parse_probe_result(json.dumps(document))
    assert legacy.boot_id is None
    assert not legacy.from_boot(BOOT)
    inspection = inspect(root, probe=legacy, now="2026-09-21T03:01:00Z", boot_id=BOOT)
    assert inspection.unchecked == ("health_endpoint_healthy", "running")
    reason = inspection.finding("health_endpoint_healthy").reason
    assert reason.startswith("stale:") and PROBE_CONTRACT_V1 in reason
    assert inspection.finding("running").evidence is not Evidence.FAILED


def test_a_v2_result_without_a_boot_id_is_refused():
    document = _result(package_digest="d").as_event()
    del document["boot_id"]
    with pytest.raises(EdgePackageRefused, match="boot_id"):
        parse_probe_result(json.dumps(document))


@pytest.mark.parametrize("boot_id", ["", "x", BOOT.upper(), BOOT + "\n", "{" + BOOT[1:], None])
def test_a_v2_result_with_a_malformed_boot_id_is_refused(boot_id):
    with pytest.raises(EdgePackageRefused, match="canonical boot id"):
        _result(boot_id=boot_id)


def test_a_v1_result_carrying_a_boot_id_is_neither_contract():
    with pytest.raises(EdgePackageRefused, match="neither contract"):
        _result(contract=PROBE_CONTRACT_V1)


def test_the_boot_id_round_trips_through_the_event(tmp_path):
    original = _result(package_digest=_digest_of(tmp_path))
    assert original.as_event()["boot_id"] == BOOT
    assert parse_probe_result(json.dumps(original.as_event())) == original


def test_the_boot_id_reader_reads_a_protected_canonical_id(tmp_path):
    path = _boot_file(tmp_path)
    assert read_current_boot_id(path, owner_uid=os.geteuid()) == BOOT


@pytest.mark.parametrize("value", ["", "garbage\n", BOOT.upper() + "\n", BOOT + "\n\n",
                                   BOOT + " \n", "x" * 100])
def test_the_boot_id_reader_refuses_anything_but_a_canonical_id(tmp_path, value):
    path = _boot_file(tmp_path, value)
    with pytest.raises(EdgePackageRefused):
        read_current_boot_id(path, owner_uid=os.geteuid())


def test_the_boot_id_reader_refuses_a_missing_file_and_a_symlink(tmp_path):
    with pytest.raises(EdgePackageRefused, match="could not be read"):
        read_current_boot_id(tmp_path / "absent", owner_uid=os.geteuid())
    link = tmp_path / "link"
    link.symlink_to(_boot_file(tmp_path))
    with pytest.raises(EdgePackageRefused, match="could not be read"):
        read_current_boot_id(link, owner_uid=os.geteuid())


@pytest.mark.parametrize("unsafe", ["owner", "mode"])
def test_the_boot_id_reader_refuses_an_unsafe_file(tmp_path, unsafe):
    path = _boot_file(tmp_path)
    if unsafe == "mode":
        path.chmod(0o666)
        owner = os.geteuid()
    else:
        if os.geteuid() == 0:
            pytest.skip("root owns the file and root is always trusted")
        owner = None  # only root is trusted by default
    with pytest.raises(EdgePackageRefused, match="unsafe ownership or mode"):
        read_current_boot_id(path, owner_uid=owner)


@pytest.mark.parametrize("case", ["same", "other", "unreadable", "v1"])
def test_installed_evidence_is_bound_to_this_boot(tmp_path, monkeypatch, case):
    from azazel_nexus import edge_package

    root = _package(tmp_path)
    state_path = tmp_path / "probe.json"
    result = _result(package_digest=_digest_of(tmp_path),
                     boot_id=OTHER_BOOT if case == "other" else BOOT)
    document = result.as_event()
    if case == "v1":
        document["contract"] = PROBE_CONTRACT_V1
        del document["boot_id"]
    state_path.write_text(json.dumps(document), encoding="utf-8")
    read_probe = edge_package.load_probe_result
    monkeypatch.setattr(edge_package, "load_probe_result",
                        lambda path: read_probe(path, owner_uid=os.geteuid()))
    read_boot = edge_package.read_current_boot_id
    monkeypatch.setattr(edge_package, "read_current_boot_id",
                        lambda path: read_boot(path, owner_uid=os.geteuid()))
    boot_path = (tmp_path / "absent-boot-id" if case == "unreadable"
                 else _boot_file(tmp_path))
    state = edge_package.installed_baseline_state(
        now="2026-09-21T03:01:00Z", package_root=root, probe_path=state_path,
        boot_id_path=boot_path,
    )
    assert state.launchable is (case == "same")
    assert state.ready is (case == "same")
    if case != "same":
        assert state.missing_for_launch() == ("health_endpoint_healthy",)


def test_the_installed_reader_uses_the_kernel_boot_id_by_default():
    import inspect as introspect

    from azazel_nexus import edge_package

    signature = introspect.signature(edge_package.installed_baseline_state)
    assert signature.parameters["boot_id_path"].default == Path(
        "/proc/sys/kernel/random/boot_id")
    assert edge_package.BOOT_ID_PATH == Path("/proc/sys/kernel/random/boot_id")


def test_installed_package_digest_only_when_the_disk_checks_pass(tmp_path):
    from azazel_nexus.edge_package import installed_package_digest

    root = _package(tmp_path)
    expected = "sha256:" + hashlib.sha256(GOOD_ARCHIVE).hexdigest()
    assert installed_package_digest(package_root=root) == expected
    (root / PIN.artifact_name).write_bytes(b"tampered")
    with pytest.raises(EdgePackageRefused):
        installed_package_digest(package_root=root)


@pytest.mark.parametrize("manifest", [
    _manifest(version="9.9.9"),
    _manifest(signed=True),
    _manifest(posture={"observe_only": False, "enforcement": True}),
])
def test_installed_package_digest_refuses_any_failed_check(tmp_path, manifest):
    from azazel_nexus.edge_package import installed_package_digest

    root = _package(tmp_path, manifest=manifest)
    with pytest.raises(EdgePackageRefused):
        installed_package_digest(package_root=root)
    with pytest.raises(EdgePackageRefused):
        installed_package_digest(package_root=tmp_path / "missing")


# -- binding the launch state to the signed package (#206 P5) ---------------


def test_nothing_established_is_not_launchable_and_claims_nothing():
    from azazel_nexus.edge_package import nothing_established
    state = nothing_established()
    assert not state.launchable and not state.ready
    assert state.missing() == CHECKS


_SIGNED = "sha256:" + "ab" * 32
_LAUNCHABLE = EdgeBaselineState(True, True, True, True, False, package_digest=_SIGNED)


@pytest.mark.parametrize("signed,probe_digest,launchable", [
    (_SIGNED, _SIGNED, True),
    # A launchable-looking state that names no probed package is refused (L3).
    (_SIGNED, None, False),
    (_SIGNED, "sha256:" + "cd" * 32, False),
    (None, _SIGNED, False),
    ("sha256:short", _SIGNED, False),
    ("SHA256:" + "AB" * 32, _SIGNED, False),
], ids=["bound", "no-probe-digest", "other-probe", "unsigned", "malformed", "not-canonical"])
def test_binding_to_the_signed_package_only_narrows(signed, probe_digest, launchable):
    from dataclasses import replace
    from azazel_nexus.edge_package import bound_to_signed_package
    state = replace(_LAUNCHABLE, package_digest=probe_digest)
    bound = bound_to_signed_package(state, signed)
    assert bound.launchable is launchable
    if not launchable:
        assert bound.missing_for_launch() == ("digest_matches",)
    unlaunchable = replace(state, health_endpoint_healthy=False)
    assert not bound_to_signed_package(unlaunchable, signed).launchable
    assert not bound_to_signed_package(object(), _SIGNED).launchable


# -- the extracted components the unit actually uses (#206 P5) -------------


def test_the_installed_components_agree_with_manifest_archive_and_extraction(tmp_path):
    from _edge_package_fixture import write_package
    from azazel_nexus.edge_package import (
        BOUND_COMPONENTS, installed_package_components, measure_extracted_components)
    root = tmp_path / "edge"
    digest, components = write_package(root)
    assert tuple(sorted(components)) == BOUND_COMPONENTS
    assert installed_package_components(package_root=root, owner_uid=os.getuid()) == (
        digest, components)
    assert measure_extracted_components(package_root=root, owner_uid=os.getuid()) == components
    # Root ownership is required in production; the test user is not root.
    if os.getuid() != 0:
        with pytest.raises(EdgePackageRefused):
            measure_extracted_components(package_root=root)


@pytest.mark.parametrize("damage", ["extracted", "member", "manifest", "link", "mode",
                                    "hardlink", "directory-mode", "absent"])
def test_the_installed_components_refuse_any_disagreement(tmp_path, damage):
    from _edge_package_fixture import archive, write_package
    from azazel_nexus.edge_package import installed_package_components
    root = tmp_path / "edge"
    write_package(root)
    binary = root / "bin/azazel-edge-core"
    manifest_path = root / PIN.manifest_name
    manifest = json.loads(manifest_path.read_text())
    if damage == "extracted":
        binary.write_bytes(b"rewritten")
    elif damage == "member":
        data = archive({"bin/azazel-edge-core": b"other",
                        "config/redirect_policy.yaml": (root / "config/redirect_policy.yaml").read_bytes()})
        (root / PIN.artifact_name).write_bytes(data)
        manifest["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
        manifest_path.write_text(json.dumps(manifest))
    elif damage == "manifest":
        manifest["components"][0]["digest"] = "sha256:" + "0" * 64
        manifest_path.write_text(json.dumps(manifest))
    elif damage == "link":
        (tmp_path / "real").write_bytes(binary.read_bytes())
        binary.unlink()
        binary.symlink_to(tmp_path / "real")
    elif damage == "mode":
        binary.chmod(0o775)
    elif damage == "hardlink":
        os.link(binary, tmp_path / "second-link")
    elif damage == "directory-mode":
        (root / "config").chmod(0o777)
    else:
        binary.unlink()
    with pytest.raises(EdgePackageRefused):
        installed_package_components(package_root=root, owner_uid=os.getuid())


def test_gateway_release_pin_and_partial_upgrade_do_not_fall_back(tmp_path):
    from azazel_nexus.edge_package import GATEWAY_PINS

    contract = _contract("gateway-pin.json")
    for cpu, pin in GATEWAY_PINS.items():
        assert pin.version == contract["architectures"][cpu].get("version", contract["version"])
        assert pin.version == ("0.2.4" if cpu == "x86_64" else "0.2.3")
        assert pin.package == contract["package"]
        assert pin.manifest_contract == contract["manifest_contract"]
        assert pin.health_contract == contract["health_contract"]
        assert pin.manifest_name == contract["architectures"][cpu]["manifest"]
        assert pin.artifact_name == contract["architectures"][cpu]["artifact"]

    root = tmp_path / "edge"
    legacy_digest, _ = write_package(root)
    assert installed_package_digest(package_root=root) == legacy_digest
    pin = GATEWAY_PINS[PIN.architecture]
    (root / pin.manifest_name).write_text("{}")
    with pytest.raises(EdgePackageRefused):
        installed_package_digest(package_root=root)
    gateway_digest, components = write_package(root, pin=pin, binary=elf_stub() + b"gateway")
    assert gateway_digest != legacy_digest
    assert edge_package.installed_package_components(
        package_root=root, owner_uid=os.getuid(),
    ) == (gateway_digest, components)
