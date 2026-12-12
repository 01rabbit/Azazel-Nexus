"""ADR-0027: this boot's activation pass, summarized for operators.

The controller writes the summary (`activation_markers.write_pass_summary`),
`az-units-observe` reads and carries it (`units-status/v3`), and status shows
it. These tests cover the shared shape, the file checks, the observer and
the text screen; the pass itself is covered in
`test_runtime_activation_pass.py`.
"""

from __future__ import annotations

import io
import json
import os

import pytest

from azazel_nexus import activation_pass_summary as aps
from azazel_nexus import operator_snapshots as snap
from azazel_nexus import runtime_paths as paths
from azazel_nexus import status_view

BOOT = "6b0f1c9e-1c1a-4f0e-9a51-0d6f3c2b7a10"
OTHER_BOOT = "0d6f3c2b-7a10-4f0e-9a51-6b0f1c9e1c1a"
NOW = 1_790_000_000.0


def _summary(**changes):
    value = dict(
        boot_id=BOOT, occurred_at="2026-12-11T23:32:27Z", generation=6,
        granted=[],
        withheld={
            "azazel-mio-entryd.service": "health_not_established: this node did not confirm",
            "azazel-edge-core.service": "health_not_established: this node did not confirm",
            "azazel-auditd.service": "outside_lease_scope: not in the approval",
        },
        missing_producers=["node_health", "edge_evidence"],
        health_findings={"commissioning_mount_timeout": "failed", "state_capacity": "ok"},
        ledger_sequence=1234)
    value.update(changes)
    return aps.build_summary(**value)


@pytest.fixture
def run_dir(tmp_path, monkeypatch):
    from azazel_nexus_runtime import activation_markers

    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid())
    run = tmp_path / "run" / "azazel-activation"
    run.mkdir(parents=True)
    for directory in (tmp_path, tmp_path / "run", run):
        directory.chmod(0o755)
    return tmp_path


# -- the shape -----------------------------------------------------------------


def test_the_summary_keeps_labels_only():
    value = _summary()
    assert value["withheld"] == [
        {"unit": "azazel-auditd.service", "reason": "outside_lease_scope"},
        {"unit": "azazel-edge-core.service", "reason": "health_not_established"},
        {"unit": "azazel-mio-entryd.service", "reason": "health_not_established"},
    ]
    assert value["failed_health_checks"] == ["commissioning_mount_timeout"]
    assert value["missing_producers"] == ["edge_evidence", "node_health"]
    assert "confirm" not in json.dumps(value)


def test_a_reason_without_a_label_is_shown_as_unlabelled():
    value = _summary(withheld={"azazel-mio-entryd.service": "Some Text: detail"})
    assert value["withheld"] == [{"unit": "azazel-mio-entryd.service", "reason": "unlabelled"}]


def test_no_health_findings_is_none_not_an_empty_list():
    assert _summary(health_findings=None)["failed_health_checks"] is None


@pytest.mark.parametrize("change", [
    {"boot_id": "not-a-boot"},
    {"occurred_at": "yesterday"},
    {"generation": -1},
    {"ledger_sequence": 0},
    {"granted": ["../etc/passwd"]},
    {"missing_producers": ["Has Space"]},
])
def test_a_value_outside_the_shape_is_refused(change):
    with pytest.raises(aps.PassSummaryRefused):
        _summary(**change)


def test_a_unit_both_granted_and_withheld_is_refused():
    value = _summary()
    value["granted"] = ["azazel-auditd.service"]
    with pytest.raises(aps.PassSummaryRefused):
        aps.check_summary(value)


# -- the file ------------------------------------------------------------------


def test_what_the_controller_writes_the_observer_reads(run_dir):
    from azazel_nexus_runtime.activation_markers import remove_pass_summary, write_pass_summary

    write_pass_summary(_summary(), run_dir)
    path = run_dir / "run/azazel-activation/last-pass"
    assert path.stat().st_mode & 0o777 == 0o644
    assert aps.inspect_pass_summary(run_dir, owner_uid=os.getuid()) == ("read", _summary())
    write_pass_summary(_summary(ledger_sequence=1300), run_dir)
    assert aps.inspect_pass_summary(run_dir, owner_uid=os.getuid())[1]["ledger_sequence"] == 1300
    assert sorted(p.name for p in path.parent.iterdir()) == ["last-pass"]
    remove_pass_summary(run_dir)
    assert aps.inspect_pass_summary(run_dir, owner_uid=os.getuid()) == ("absent", None)
    remove_pass_summary(run_dir)  # nothing to remove is fine


def test_a_missing_parent_is_absent(tmp_path):
    assert aps.inspect_pass_summary(tmp_path, owner_uid=os.getuid()) == ("absent", None)


@pytest.mark.parametrize("tamper", ["mode", "owner", "link", "content", "duplicate", "size"])
def test_a_file_the_controller_did_not_write_is_refused(run_dir, tamper):
    from azazel_nexus_runtime.activation_markers import write_pass_summary

    write_pass_summary(_summary(), run_dir)
    path = run_dir / "run/azazel-activation/last-pass"
    owner = os.getuid()
    if tamper == "mode":
        path.chmod(0o666)
    elif tamper == "owner":
        owner = os.getuid() + 1
    elif tamper == "link":
        os.link(path, path.parent / "second")
    elif tamper == "content":
        value = json.loads(path.read_text())
        value["note"] = "extra"
        path.write_text(json.dumps(value))
    elif tamper == "duplicate":
        path.write_text(path.read_text()[:-1] + ',"generation":7}')
    elif tamper == "size":
        path.write_bytes(b" " * (aps.PASS_SUMMARY_LIMIT + 1))
    assert aps.inspect_pass_summary(run_dir, owner_uid=owner) == ("refused", None)


def test_a_symbolic_link_is_refused(run_dir, tmp_path):
    target = tmp_path / "elsewhere"
    target.write_bytes(aps.encode_summary(_summary()))
    target.chmod(0o644)
    (run_dir / "run/azazel-activation/last-pass").symlink_to(target)
    assert aps.inspect_pass_summary(run_dir, owner_uid=os.getuid()) == ("refused", None)


# -- the observer --------------------------------------------------------------


def test_only_this_boots_summary_is_passed_on(run_dir):
    from azazel_nexus_runtime.activation_markers import write_pass_summary

    write_pass_summary(_summary(), run_dir)
    uid = os.getuid()
    assert aps.observe_pass_summary(run_dir, owner_uid=uid, boot_id=BOOT) == {
        "status": "read", "summary": _summary()}
    assert aps.observe_pass_summary(run_dir, owner_uid=uid, boot_id=OTHER_BOOT) == {
        "status": "stale", "summary": None}
    assert aps.observe_pass_summary(run_dir, owner_uid=uid, boot_id=None) == {
        "status": "boot_unknown", "summary": None}


def test_the_observer_puts_the_summary_in_a_v3_snapshot():
    from azazel_nexus_runtime import units_observe

    class Reader:
        def read_all(self):
            return {}

    observation = {"status": "read", "summary": _summary()}
    value = units_observe.observe(Reader(), clock=lambda: NOW, granted=lambda: [],
                                  summary=lambda: observation)
    assert value["schema"] == snap.UNITS_SCHEMA
    assert value["activation_pass"] == observation
    assert snap.read_units_status(json.dumps(value).encode()) == value


def test_a_snapshot_written_with_sorted_keys_is_read():
    # The snapshot writer sorts keys (as on the pilot, 2026-12-12): order is
    # not part of the shape.
    observation = {"status": "read", "summary": _summary()}
    value = snap.units_snapshot({}, NOW, (), observation)
    assert snap.read_units_status(json.dumps(value, sort_keys=True).encode()) == value


def test_a_summary_file_with_sorted_keys_is_read(run_dir):
    path = run_dir / "run/azazel-activation/last-pass"
    path.write_text(json.dumps(_summary(), sort_keys=True))
    path.chmod(0o644)
    assert aps.inspect_pass_summary(run_dir, owner_uid=os.getuid()) == ("read", _summary())


@pytest.mark.parametrize("observation", [
    {"status": "read", "summary": None},
    {"status": "absent", "summary": "x"},
    {"status": "guessed", "summary": None},
    {"status": "absent"},
])
def test_a_snapshot_with_another_observation_is_refused(observation):
    value = snap.units_snapshot({}, NOW, (), observation)
    assert snap.read_units_status(json.dumps(value).encode()) is None


# -- status --------------------------------------------------------------------


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setenv("AZAZEL_ROOT", str(tmp_path))
    return tmp_path


def _place(observation):
    states = {unit: {"LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead"}
              for unit in snap.OBSERVED_UNITS}
    value = snap.units_snapshot(states, NOW, (), observation)
    path = paths.units_status_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(value).encode())


def _text():
    out = io.StringIO()
    status_view._text_operator_snapshots({"services": status_view._services(NOW + 1)}, out)
    return out.getvalue()


def test_status_shows_why_the_pass_withheld(root):
    _place({"status": "read", "summary": _summary()})
    section = status_view._services(NOW + 1)
    shown = section["snapshot"]["activation_pass"]["summary"]
    assert "boot_id" not in shown and shown["withheld"] == ["boot_id"]
    assert shown["withheld_units"][0] == {"unit": "azazel-auditd.service",
                                          "reason": "outside_lease_scope"}
    text = _text()
    assert ("activation pass (this boot, 2026-12-11T23:32:27Z, activation ledger #1234):"
            " granted 0, withheld 3") in text
    assert ("withheld for health_not_established: azazel-edge-core.service,"
            " azazel-mio-entryd.service") in text
    assert "withheld for outside_lease_scope: azazel-auditd.service" in text
    assert "health checks not ok: commissioning_mount_timeout" in text
    assert "producers missing: edge_evidence, node_health" in text
    assert BOOT not in text


@pytest.mark.parametrize("status, words", [
    ("absent", "no pass summary in this boot"),
    ("refused", "the pass summary was refused"),
    ("stale", "from another boot"),
    ("boot_unknown", "this boot's id could not be read"),
])
def test_status_says_why_there_is_no_summary(root, status, words):
    _place({"status": status, "summary": None})
    assert status_view._services(NOW + 1)["snapshot"]["activation_pass"] == {
        "status": status, "summary": None}
    assert words in _text()


def test_an_older_snapshot_says_nothing_about_the_pass(root):
    states = {unit: {"LoadState": "loaded", "ActiveState": "active", "SubState": "running"}
              for unit in snap.OBSERVED_UNITS}
    value = snap.units_snapshot(states, NOW)
    del value["activation_pass"]
    value["schema"] = snap.UNITS_SCHEMA_V2
    path = paths.units_status_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(value).encode())
    assert status_view._services(NOW + 1)["snapshot"]["activation_pass"] is None
    assert "activation pass" not in _text()
