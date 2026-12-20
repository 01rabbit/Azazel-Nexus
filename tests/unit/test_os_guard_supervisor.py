import socket
from threading import Lock
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from tools import os_listener_inventory as inventory
from tools import os_guard_supervisor as supervisor
from tools.os_guard_controller import Unsafe


SSH = inventory.Endpoint("ssh.socket", 22, socket.AF_INET6)
UI = inventory.UI
ROWS = {(UI.family, 8443, 100), (SSH.family, 22, 200)}


def fixture(monkeypatch, before=ROWS, after=ROWS):
    def listener(item, fd, address, device):
        sock = Mock(family=item.family)
        sock.fileno.return_value = fd
        sock.getsockname.return_value = (address, item.port)
        sock.getsockopt.side_effect = lambda level, key, *_: {
            socket.SO_TYPE: socket.SOCK_STREAM, socket.SO_PROTOCOL: socket.IPPROTO_TCP,
            socket.SO_ACCEPTCONN: 1, socket.SO_BINDTODEVICE: device,
        }[key]
        return sock

    monkeypatch.setattr(inventory, "_snapshot", Mock(side_effect=[before, after]))
    monkeypatch.setattr(inventory, "os", SimpleNamespace(fstat=lambda fd: SimpleNamespace(st_ino=fd)))
    return {UI: listener(UI, 100, "127.0.0.1", b""),
            SSH: listener(SSH, 200, "::", b"br0\x00")}


def test_loopback_exception_is_only_for_ui(monkeypatch):
    sockets = fixture(monkeypatch)
    inventory.check_listeners((22, 8443), (SSH, UI), sockets)
    sockets = fixture(monkeypatch)
    sockets[UI].getsockname.return_value = ("0.0.0.0", 8443)
    with pytest.raises(Unsafe):
        inventory.check_listeners((22, 8443), (SSH, UI), sockets)


@pytest.mark.parametrize("row", [(2, 22, 201), (10, 8443, 300), (2, 8443, 101)])
def test_other_listener_even_if_transient(monkeypatch, row):
    for a, b in ((ROWS, ROWS | {row}), (ROWS | {row}, ROWS)):
        with pytest.raises(Unsafe):
            inventory.check_listeners((22, 8443), (SSH, UI), fixture(monkeypatch, a, b))


@pytest.mark.parametrize("ports", [(22,), (8443,), (22, 8443, 2222), (22, 22, 8443)])
def test_missing_coverage(monkeypatch, ports):
    with pytest.raises(Unsafe):
        inventory.check_listeners(ports, (SSH, UI), fixture(monkeypatch))


def test_real_table_shape(tmp_path, monkeypatch):
    for family, remote in (("tcp", "rem_address"), ("tcp6", "remote_address")):
        (tmp_path / family).write_text(
            f"sl local_address {remote} st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
            "0: 0100007F:20FB 00000000:0000 0A 0:0 0:0 0 0 0 345\n"
            "1: 0100007F:20FB 00000000:0000 01 0:0 0:0 0 0 0 346\n")
    monkeypatch.setattr(inventory, "Path", lambda _: tmp_path)
    assert inventory._snapshot() == {(2, 8443, 345), (10, 8443, 345)}


def test_pre_expiry_rejects_even_if_renewed_after_gap(monkeypatch):
    clock = Mock(return_value=10)
    monkeypatch.setattr(supervisor, "boottime", clock)
    monkeypatch.setattr(supervisor, "time", SimpleNamespace(time_ns=clock))
    sample = SimpleNamespace(valid_until_ns=2_000_000_000)
    window = supervisor.SweepWindow(lambda: sample)
    assert window() is sample
    assert window.deadline == 750_000_000
    clock.return_value = window.deadline
    sample.valid_until_ns *= 2
    with pytest.raises(Unsafe):
        window()


@pytest.mark.parametrize("jump", [-100_000_000, 100_000_000])
def test_clock_step_stops_epoch(monkeypatch, jump):
    monkeypatch.setattr(supervisor, "boottime", lambda: 1)
    wall = Mock(side_effect=[10**10, 10**10 + jump])
    monkeypatch.setattr(supervisor, "time", SimpleNamespace(time_ns=wall))
    window = supervisor.SweepWindow(lambda: SimpleNamespace(valid_until_ns=2_000_000_000))
    window()
    with pytest.raises(Unsafe):
        window()


def test_supervisor_stops_before_deadline(monkeypatch):
    obj = supervisor.SupervisedSession.__new__(supervisor.SupervisedSession)
    obj._lock, obj._closed, obj._guard = Lock(), False, Mock()
    obj._window = SimpleNamespace(deadline=10_000_000)
    obj._rollback = Mock()
    obj._rollback.wait.return_value = False
    obj.reconcile = Mock()
    stop = Mock()
    stop.is_set.return_value = stop.wait.return_value = False
    monkeypatch.setattr(supervisor, "boottime", Mock(side_effect=[0, 10_000_000]))
    obj.serve(stop)
    obj._rollback.wait.assert_called_once_with(stop, 0.01)
    obj._guard.withdraw.assert_called_once()
    assert obj._closed


@pytest.mark.parametrize("change", ["create", "append", "replace", "delete"])
def test_rollback_metadata_stops_wait(tmp_path, change):
    ledger = tmp_path / "edge.tasks.json"
    audit = tmp_path / "edge.tasks.rollback-audit.jsonl"
    if change != "create":
        audit.write_bytes(b"old")
    watcher = supervisor.RollbackWatch(ledger)
    assert not watcher.changed()
    if change == "delete":
        audit.unlink()
    elif change == "replace":
        replacement = tmp_path / "next"
        replacement.write_bytes(b"old")
        replacement.replace(audit)
    else:
        with audit.open("ab") as stream:
            stream.write(b"event")
    event = Mock()
    assert watcher.wait(event, 1)
    event.wait.assert_not_called()


def test_rollback_symlink_never_followed(tmp_path):
    (tmp_path / "edge.rollback-audit.jsonl").symlink_to("missing")
    with pytest.raises(Unsafe):
        supervisor.RollbackWatch(tmp_path / "edge.json")


def test_rollback_during_read_blocks_publication(tmp_path):
    obj = supervisor.SupervisedSession.__new__(supervisor.SupervisedSession)
    obj._ledger = tmp_path / "edge.json"

    def reader():
        (tmp_path / "edge.rollback-audit.jsonl").touch()
        return SimpleNamespace(valid_until_ns=10**18)

    guarded = obj._prepare_reader(reader)
    with pytest.raises(Unsafe, match="rollback observed"):
        guarded()
