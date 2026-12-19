from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import json
import os
import socket
from threading import Lock
from unittest.mock import Mock

import pytest

from tools import os_guard_session as session
from tools.os_management_socket import require_protected


EPOCH = "a" * 32
PEER = (101, 65501, 65501)


def channel(monkeypatch, peer=PEER):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    sock = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
    sock.getsockopt.return_value = session._CREDS.pack(*peer)
    sock.send.side_effect = len
    return sock


def response(sock, *, sender=PEER, flags=0, stale=False, serial=1):
    data = json.loads(sock.send.call_args.args[0])
    if stale:
        data["nonce"] = "replayed"
    data["evidence"] = asdict(session.Evidence(
        EPOCH, serial, 100, 200, True, True, True,
        (session.Approval("release-" + "b" * 16,
                          session.Flow("wan0", "192.0.2.2", "192.0.2.1", 80, "192.0.2.1")),)))
    creds = [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, session._CREDS.pack(*sender))]
    return json.dumps(data).encode(), creds, flags, None


def test_authenticated_round_trip_and_replay(monkeypatch):
    sock = channel(monkeypatch)
    sock.recvmsg.side_effect = lambda *_: response(sock)
    verify = session.LocalAuthority(sock, PEER[1], EPOCH)
    assert verify().approvals[0].flow.port == 80
    with pytest.raises(session.Unsafe):
        verify()


@pytest.mark.parametrize("bad", [
    {"sender": (102, *PEER[1:])}, {"sender": (101, 1000, 65501)},
    {"stale": True}, {"flags": socket.MSG_CTRUNC}, {"flags": socket.MSG_TRUNC},
    {"serial": True},
])
def test_reject_relay_or_truncation(monkeypatch, bad):
    sock = channel(monkeypatch)
    sock.recvmsg.side_effect = lambda *_: response(sock, **bad)
    with pytest.raises(session.Unsafe):
        session.LocalAuthority(sock, PEER[1], EPOCH)()


def test_no_self_approval(monkeypatch):
    with pytest.raises(session.Unsafe):
        session.LocalAuthority(channel(monkeypatch), 1000, EPOCH)


def test_real_flock_is_compatible_with_edge(tmp_path):
    path = tmp_path / "ledger"
    lock = tmp_path / ".ledger.lock"
    with lock.open("xb") as edge:
        lock.chmod(0o600)
        with session.ledger_barrier(path, os.getuid()):
            with pytest.raises(BlockingIOError):
                fcntl.flock(edge, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(edge, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(BlockingIOError), session.ledger_barrier(path, os.getuid()):
            pytest.fail("concurrent writer")
    with pytest.raises(session.Unsafe), session.ledger_barrier(path, os.getuid()):
        lock.unlink()
        lock.touch(mode=0o600)


def controller(monkeypatch, events):
    @contextmanager
    def barrier(*_, **kwargs):
        events.append("lock")
        yield
        events.append("unlock")

    monkeypatch.setattr(session, "ledger_barrier", barrier)
    obj = session.Session.__new__(session.Session)
    obj._closed = False
    obj._lock = Lock()
    obj._ledger, obj._uid = "unused", 1
    obj._authority = lambda: events.append("authenticate")
    obj._guard = Mock()
    obj._guard.reconcile.side_effect = lambda: events.append("publish")
    obj._guard.withdraw.side_effect = lambda: events.append("hold")
    return obj


def test_serialized_teardown(monkeypatch):
    events = []
    obj = controller(monkeypatch, events)
    obj.reconcile()
    obj.teardown(lambda: events.append("release"))
    assert events == ["authenticate", "lock", "publish", "unlock",
                      "hold", "lock", "unlock", "release"]
    with pytest.raises(session.Unsafe):
        obj.reconcile()


def test_unconfirmed_hold_blocks_release(monkeypatch):
    obj = controller(monkeypatch, [])
    obj._guard.withdraw.side_effect = session.Unsafe()
    release = Mock()
    with pytest.raises(session.Unsafe):
        obj.teardown(release)
    release.assert_not_called()


def test_lost_authority_withdraws(monkeypatch):
    obj = controller(monkeypatch, [])
    obj._authority = Mock(side_effect=TimeoutError())
    with pytest.raises(session.Unsafe):
        obj.reconcile()
    obj._guard.withdraw.assert_called_once()
    obj._guard.reconcile.assert_not_called()


@pytest.mark.parametrize("binding", [b"", b"wan0\0", b"br0\0"])
def test_management_binding(binding):
    sock = Mock(family=socket.AF_INET6)
    sock.getsockname.return_value = ("::", 8443)
    sock.getsockopt.side_effect = [socket.SOCK_STREAM, 1, socket.IPPROTO_TCP, binding]
    if binding == b"br0\0":
        require_protected(sock, 8443)
    else:
        with pytest.raises(session.Unsafe):
            require_protected(sock, 8443)



def test_busy_teardown_is_terminal_and_never_calls_edge(monkeypatch):
    obj = controller(monkeypatch, [])
    monkeypatch.setattr(session, "ledger_barrier", Mock(side_effect=BlockingIOError()))
    callback = Mock()
    with pytest.raises(session.Unsafe, match="Edge writer active; release not called"):
        obj.teardown(callback)
    callback.assert_not_called()
    obj._guard.withdraw.assert_called_once()
    with pytest.raises(session.Unsafe, match="closed epoch"):
        obj.teardown(callback)


def test_staging_rejects_service_dropins(tmp_path):
    from pathlib import Path
    from tools.os_management_socket import check_dropins

    template = Path(__file__).resolve().parents[2] / "packaging/review/os-guard/protected-socket.conf"
    expected = ("ssh.socket",)
    with pytest.raises(session.Unsafe):
        check_dropins(tmp_path, expected)
    target = tmp_path / "ssh.socket.d" / template.name
    target.parent.mkdir()
    target.write_bytes(template.read_bytes())
    check_dropins(tmp_path, expected)
    override = target.with_name("zz-override.conf")
    override.write_text("[Socket]\nBindToDevice=\n")
    with pytest.raises(session.Unsafe):
        check_dropins(tmp_path, expected)
    override.unlink()
    wrong = tmp_path / "ssh.service.d" / template.name
    wrong.parent.mkdir()
    wrong.write_bytes(template.read_bytes())
    with pytest.raises(session.Unsafe):
        check_dropins(tmp_path, expected)
    wrong.unlink()
    target.write_bytes(b"[Socket]")
    with pytest.raises(session.Unsafe):
        check_dropins(tmp_path, expected)
    target.unlink()
    target.symlink_to(template)
    with pytest.raises(session.Unsafe):
        check_dropins(tmp_path, expected)


def test_publication_retries_short_contention(tmp_path, monkeypatch):
    (tmp_path / ".ledger.lock").touch(mode=0o600)
    attempts = Mock(side_effect=[BlockingIOError(), None])
    monkeypatch.setattr(session.fcntl, "flock", attempts)
    monkeypatch.setattr(session.time, "monotonic_ns", lambda: 10)
    with session.ledger_barrier(tmp_path / "ledger", os.getuid(), wait=True):
        assert attempts.call_count == 2


def test_publication_lock_wait_is_bounded(tmp_path, monkeypatch):
    (tmp_path / ".ledger.lock").touch(mode=0o600)
    monkeypatch.setattr(session.fcntl, "flock", Mock(side_effect=BlockingIOError()))
    monkeypatch.setattr(session.time, "monotonic_ns", Mock(side_effect=[0, 20_000_000]))
    with pytest.raises(BlockingIOError), session.ledger_barrier(
            tmp_path / "ledger", os.getuid(), wait=True):
        pytest.fail("lock wait exceeded")
