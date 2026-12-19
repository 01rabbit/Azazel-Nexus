"""Review-only OS session. No service activation or network configuration."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import time
from threading import Lock

from tools.os_edge_verifier import Approval, EdgeReader, Evidence, _unique
from tools.os_guard_controller import Flow, Guard, Unsafe
from tools.os_guard_mirror import MirroredNft


_CREDS = struct.Struct("3i")
_DOMAIN = "azazel-os-web-approval/v1"


class LocalAuthority:
    """Dedicated connected Linux SOCK_SEQPACKET channel, supplied by OS supervisor."""

    def __init__(self, channel, uid, epoch):
        if (channel.family != socket.AF_UNIX or channel.type != socket.SOCK_SEQPACKET
                or type(uid) is not int or uid <= 0 or uid == os.geteuid()
                or type(epoch) is not str or not re.fullmatch("[0-9a-f]{32}", epoch)):
            raise Unsafe("untrusted channel")
        peer = _CREDS.unpack(channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                _CREDS.size))
        if peer[0] <= 0 or peer[1] != uid:
            raise Unsafe("wrong authority")
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        channel.settimeout(0.05)
        self._socket, self._peer, self._epoch = channel, peer, epoch
        self._serial = -1

    def __call__(self):
        challenge = secrets.token_hex(32)
        request = dict(domain=_DOMAIN, epoch=self._epoch, nonce=challenge)
        wire = json.dumps(request).encode("ascii")
        if self._socket.send(wire) != len(wire):
            raise Unsafe("incomplete challenge")
        data, ancillary, flags, _ = self._socket.recvmsg(
            32768, socket.CMSG_SPACE(_CREDS.size), socket.MSG_CMSG_CLOEXEC)
        credentials = []
        unexpected = False
        for level, kind, value in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS:
                credentials.append(_CREDS.unpack(value))
            else:
                unexpected = True
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    for fd, in struct.iter_unpack("i", value):
                        os.close(fd)
        if (unexpected or credentials != [self._peer]
                or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)):
            raise Unsafe("untrusted sender")
        reply = json.loads(data.decode("ascii"), object_pairs_hook=_unique)
        if type(reply) is not dict or set(reply) != {*request, "evidence"} or any(
                reply[k] != v for k, v in request.items()):
            raise Unsafe("stale or misdirected reply")
        body = reply["evidence"]
        if type(body) is not dict or body.get("epoch") != self._epoch:
            raise Unsafe("wrong epoch")
        approvals = body.pop("approvals")
        if type(approvals) is not list or len(approvals) > 64:
            raise Unsafe("invalid approvals")
        parsed = []
        for row in approvals:
            if (type(row) is not dict or set(row) != {"task_id", "flow"}
                    or type(row["task_id"]) is not str
                    or not re.fullmatch("release-[0-9a-f]{16}", row["task_id"])):
                raise Unsafe("invalid approval")
            parsed.append(Approval(row["task_id"], Flow(**row["flow"])))
        result = Evidence(approvals=tuple(parsed), **body)
        if type(result.serial) is not int or result.serial <= self._serial:
            raise Unsafe("replayed serial")
        self._serial = result.serial
        return result


@contextmanager
def ledger_barrier(ledger, uid, *, wait=False):
    """Match be990ddc's sidecar flock. Never create or replace the lock."""
    path = Path(ledger)
    if not path.is_absolute() or type(uid) is not int or uid < 0:
        raise Unsafe("invalid ledger identity")
    lock = path.with_name("." + path.name + ".lock")
    fd = os.open(lock, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise Unsafe("untrusted Edge lock")
        # Only publication can tolerate brief normal sweeper contention.
        # No deadline extension, no grant during retry, no wait on teardown.
        limit = time.monotonic_ns() + 20_000_000
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not wait or time.monotonic_ns() >= limit:
                    raise
                time.sleep(0.001)
                if time.monotonic_ns() >= limit:
                    raise
        if not os.path.samestat(info, lock.lstat()):
            raise Unsafe("lock replaced")
        yield
        if not os.path.samestat(info, lock.lstat()):
            raise Unsafe("lock replaced")
    finally:
        os.close(fd)


class Session:
    """Only a verified supervisor may invoke the session and teardown callback."""

    def __init__(self, *, channel, authority_uid, ledger, edge_uid, epoch, wan,
                 management, hold_hash, web_hash):
        if authority_uid == edge_uid:
            raise Unsafe("Edge cannot approve its own redirect")
        self._authority = LocalAuthority(channel, authority_uid, epoch)
        self._ledger, self._uid = ledger, edge_uid
        self._lock = Lock()
        self._closed = False
        reader = EdgeReader(ledger, edge_uid, lambda: self._evidence)
        self._guard = Guard(wan, management, epoch, self._prepare_reader(reader),
                            backend=MirroredNft())
        self._guard.deploy(hold_hash=hold_hash, web_hash=web_hash, previous_hash=hold_hash)

    def _prepare_reader(self, reader):
        return reader

    def _preflight(self):
        """Subclasses may require additional OS-side checks before renewal."""

    def reconcile(self):
        with self._lock:
            if self._closed:
                raise Unsafe("closed epoch")
            # Never wait for the authority while holding Edge's lock.
            entered = False
            committed = False
            try:
                self._preflight()
                self._evidence = self._authority()
                with ledger_barrier(self._ledger, self._uid, wait=True):
                    entered = True
                    self._guard.reconcile()
                    committed = True
            except Exception:
                self._closed = True
                # Guard.reconcile already attempts HOLD for internal errors.
                if not entered or committed:
                    self._guard.withdraw()
                raise Unsafe("session closed; confirm isolation") from None

    def teardown(self, release):
        with self._lock:
            if self._closed:
                raise Unsafe("closed epoch")
            self._closed = True
            # An Edge writer may own the lock already. Remove our permissions
            # first, even in that case. No callback unless HOLD is confirmed.
            self._guard.withdraw()
            try:
                with ledger_barrier(self._ledger, self._uid):
                    pass
            except BlockingIOError:
                raise Unsafe("Edge writer active; release not called") from None
            except OSError:
                raise Unsafe("Edge lock unavailable; release not called") from None
            # Edge takes LOCK_EX internally. Never call it under LOCK_SH.
            return release()
