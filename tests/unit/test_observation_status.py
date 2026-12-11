"""The observation API reports fresh, authenticated evidence or fails closed."""

import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from azazel_nexus import observation_status as status

BOOT = "0f0e0d0c-0b0a-4908-8706-050403020100"
NOW = 25_000_000_000
MARKER = (8, 20, 100)
WATCH_PID = 300
WATCH_TICKS = 400


@pytest.fixture
def snapshot(monkeypatch):
    document = {
        "schema": status.STATUS_SCHEMA,
        "state": "ready",
        "reason": "unique_signed_observation_match",
        "boot_id": BOOT,
        "observed_boottime_ns": NOW - status.MAX_READY_AGE_NS,
        "grant_marker": list(MARKER),
        "watch_pid": WATCH_PID,
        "watch_started_ticks": WATCH_TICKS,
    }
    monkeypatch.setattr(status, "_read_document", lambda: document)
    monkeypatch.setattr(status, "read_current_boot_id", lambda: BOOT)
    monkeypatch.setattr(status, "read_boottime_ns", lambda: NOW)
    monkeypatch.setattr(status, "_edge_grant_marker", lambda: MARKER)
    monkeypatch.setattr(status, "_watch_is_live", lambda pid, ticks: (pid, ticks) == (WATCH_PID, WATCH_TICKS))
    return document


def test_only_current_ready_state_exposes_a_private_queue_epoch(snapshot):
    state = status.observation_state()
    assert state.available
    assert state.valid_for_ms == 0
    assert state.ready_epoch == (WATCH_PID, WATCH_TICKS, *MARKER)
    assert status.public_section(state) == {
        "available": True, "status": "ready", "reason_code": "unique_signed_observation_match",
    }
    assert status.read_public_section({**status.public_section(state), "boot_id": BOOT}) == (
        status.public_section(state)
    )
    snapshot["observed_boottime_ns"] = NOW - 500_000_000
    assert status.observation_state().valid_for_ms == 1500


@pytest.mark.parametrize(("field", "value"), [
    ("schema", "unknown"), ("boot_id", "other boot"), ("observed_boottime_ns", NOW + 1),
    ("grant_marker", [True, 20, 100]), ("watch_pid", True), ("watch_started_ticks", WATCH_TICKS + 1),
    ("reason", "observation_identity_changed"), ("raw_inventory", {"not": "permitted"}),
])
def test_bad_or_unmatched_ready_document_never_reports_ready(snapshot, field, value):
    snapshot[field] = value
    reading = status.observation_state()
    assert reading.status == "unavailable"
    assert reading.ready_epoch is None


def test_stale_replaced_or_dead_watcher_never_reports_ready(snapshot, monkeypatch):
    snapshot["observed_boottime_ns"] -= 1
    assert status.observation_state().reason_code == "observation_status_stale"
    snapshot["observed_boottime_ns"] = NOW
    monkeypatch.setattr(status, "_edge_grant_marker", lambda: None)
    assert status.observation_state().reason_code == "observation_grant_changed"
    monkeypatch.setattr(status, "_edge_grant_marker", lambda: MARKER)
    monkeypatch.setattr(status, "_watch_is_live", lambda pid, ticks: False)
    assert status.observation_state().status == "unavailable"


def test_a_positive_record_can_expire_while_checking_its_sources(snapshot, monkeypatch):
    clock = iter((NOW, NOW + 1))
    monkeypatch.setattr(status, "read_boottime_ns", lambda: next(clock))
    assert status.observation_state().reason_code == "observation_status_stale"


def test_same_boot_commissioning_failure_does_not_clear_with_age_or_absent_marker(snapshot, monkeypatch):
    monkeypatch.setattr(status, "_edge_grant_marker", lambda: None)
    snapshot.update(state="commissioning_required", reason="observation_identity_changed",
                    observed_boottime_ns=1, grant_marker=None, watch_pid=None, watch_started_ticks=None)
    reading = status.observation_state()
    assert reading.status == "commissioning_required"
    assert reading.ready_epoch is None
    monkeypatch.setattr(status, "read_current_boot_id", lambda: "different boot")
    assert status.observation_state().status == "unavailable"


def test_live_proc_identity_is_available():
    assert status.process_start_ticks(os.getpid()) > 0
    assert status.process_start_ticks(False) is None
    assert status.process_start_ticks(0) is None


@pytest.fixture
def status_file(tmp_path, monkeypatch):
    if os.geteuid() == 0:
        pytest.skip("the publisher is not a root account")
    directory = tmp_path / "azazel-observation"
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)
    path = directory / "status.json"
    path.write_text(json.dumps({"state": "fixture"}))
    path.chmod(0o644)
    monkeypatch.setattr(status, "STATUS_PATH", path)
    monkeypatch.setattr(status, "_RUN_OWNER", os.geteuid())
    monkeypatch.setattr(status.pwd, "getpwnam",
                        lambda name: SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid()))
    return path


def test_authenticates_runtime_path_and_file(status_file):
    path = status_file
    assert status._read_document() == {"state": "fixture"}
    path.chmod(0o664)
    assert status.observation_state().status == "unavailable"
    path.unlink()
    path.symlink_to(path.parent / "other")
    assert status.observation_state().status == "unavailable"
    path.unlink()
    path.write_text('{"state":"ready","state":"ready"}')
    path.chmod(0o644)
    with pytest.raises(ValueError, match="duplicate"):
        status._read_document()


@pytest.mark.parametrize(("mode", "function", "is_live"), [
    ("r+", "lockf", True),
    ("r+", "publishing", False),
    ("r", "flock", False),
])
def test_only_watcher_owned_live_posix_write_lock_counts(status_file, mode, function, is_live):
    started = status_file.with_name("started")
    started.write_text("")
    started.chmod(0o644)
    child_program = """
import fcntl, os, sys
with open(sys.argv[1], sys.argv[2]) as stream:
    if sys.argv[3] == "flock":
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    else:
        stream.write(f"{os.getpid()} 400\\n")
        stream.flush()
        fcntl.lockf(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0)
        if sys.argv[3] == "publishing":
            fcntl.lockf(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 1)
    print(os.getpid(), flush=True)
    sys.stdin.read()
"""
    with subprocess.Popen(
        [sys.executable, "-c", child_program, str(started), mode, function],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as child:
        try:
            pid = int(child.stdout.readline())
            if function == "flock":
                started.write_text(f"{pid} 400\n")
            assert status._watch_is_live(pid, 400) is is_live
            assert not status._watch_is_live(pid, 401)
            started.write_text(f"{pid + 1} 400\n")
            assert not status._watch_is_live(pid + 1, 400)
            started.write_text(f"{pid} 400\n")
        finally:
            child.communicate(timeout=5)
    assert child.returncode == 0
    assert not status._watch_is_live(pid, 400)


def test_gateway_read_requires_own_marker_and_hides_acquisition_epoch(snapshot, monkeypatch):
    epoch = "01020304-0506-4708-890a-0b0c0d0e0f00"
    gateway = dict(snapshot, schema=status.GATEWAY_STATUS_SCHEMA, acquisition_epoch=epoch,
                   protected_ethernet="signed")
    seen = []
    monkeypatch.setattr(status, "_read_document", lambda *args: gateway if args else snapshot)
    monkeypatch.setattr(status, "_watch_is_live", lambda *args: True)
    monkeypatch.setattr(status, "inspect_grant_marker", lambda unit: seen.append(unit) or MARKER)
    assert status.observation_state().acquisition_epoch is None
    ready = status.observation_state("gateway")
    assert ready.available and ready.acquisition_epoch == epoch
    assert seen == ["azazel-edge-gateway.service"]
    assert epoch not in json.dumps(status.public_section(ready))
    gateway["acquisition_epoch"] = None
    assert not status.observation_state("gateway").available
    assert status.observation_state().available
    gateway["acquisition_epoch"] = epoch
    monkeypatch.setattr(status, "inspect_grant_marker", lambda unit: None)
    assert status.observation_state("gateway").reason_code == "observation_grant_changed"


def _gateway_reader(snapshot, monkeypatch, **fields):
    epoch = "01020304-0506-4708-890a-0b0c0d0e0f00"
    gateway = dict(snapshot, schema=status.GATEWAY_STATUS_SCHEMA, acquisition_epoch=epoch, **fields)
    monkeypatch.setattr(status, "_read_document", lambda *args: gateway if args else snapshot)
    monkeypatch.setattr(status, "_watch_is_live", lambda *args: True)
    monkeypatch.setattr(status, "inspect_grant_marker", lambda unit: MARKER)
    return gateway


@pytest.mark.parametrize("word", ["signed", "none_signed"])
def test_gateway_reports_what_the_signed_topology_says_of_protected_ethernet(snapshot, monkeypatch, word):
    """ADR-0026: the ready watcher's word reaches the state, nothing else does."""
    _gateway_reader(snapshot, monkeypatch, protected_ethernet=word)
    ready = status.observation_state("gateway")
    assert ready.available and ready.protected_ethernet == word
    assert status.read_protected_ethernet(
        {**status.public_section(ready), "protected_ethernet": word}) == word


@pytest.mark.parametrize("word", [None, "none", "absent", 0, True])
def test_gateway_refuses_an_unknown_protected_ethernet_word_when_ready(snapshot, monkeypatch, word):
    _gateway_reader(snapshot, monkeypatch, protected_ethernet=word)
    assert not status.observation_state("gateway").available


def test_gateway_refuses_the_current_schema_without_the_protected_ethernet_field(snapshot, monkeypatch):
    _gateway_reader(snapshot, monkeypatch)
    assert not status.observation_state("gateway").available


def test_an_earlier_gateway_watcher_is_still_read_and_says_nothing_of_ethernet(snapshot, monkeypatch):
    gateway = _gateway_reader(snapshot, monkeypatch)
    gateway["schema"] = "azazel-nexus/observation-status/2"
    ready = status.observation_state("gateway")
    assert ready.available and ready.protected_ethernet is None
    gateway["protected_ethernet"] = "signed"
    assert not status.observation_state("gateway").available


def test_a_withdrawn_gateway_carries_no_protected_ethernet_word(snapshot, monkeypatch):
    gateway = _gateway_reader(snapshot, monkeypatch, protected_ethernet="none_signed")
    gateway.update(state="commissioning_required", reason="observation_identity_changed",
                   grant_marker=None, watch_pid=None, watch_started_ticks=None,
                   acquisition_epoch=None)
    assert status.observation_state("gateway") == status._UNAVAILABLE
    gateway["protected_ethernet"] = None
    withdrawn = status.observation_state("gateway")
    assert withdrawn.status == "commissioning_required" and withdrawn.protected_ethernet is None


@pytest.mark.parametrize("raw", [
    None, {"available": False, "protected_ethernet": "none_signed"},
    {"available": True, "protected_ethernet": "maybe"}, {"available": True},
])
def test_the_ui_boundary_reads_no_protected_ethernet_word_it_cannot_trust(raw):
    assert status.read_protected_ethernet(raw) is None
