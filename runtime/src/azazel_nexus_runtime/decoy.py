"""`az-decoy`: answers flows Edge redirected, and records them (ADR-0029 D3, D6).

Runs as `azlure` with no capability, `AF_UNIX` only and `PrivateNetwork=yes`:
its own network namespace holds nothing but loopback. It makes no socket
of its own. systemd listens on the redirect targets
(`azazel-decoy-ssh.socket`, `azazel-decoy-http.socket`) in the host's
namespace and passes the listeners; this process only accepts on them.
It can open no connection, runs no command, relays nothing and changes
nothing on the host.

- SSH (`ssh` descriptor): a real SSH handshake (paramiko, owner decision
  2026-12-12) with Debian 13's OpenSSH identification line and the decoy's
  own host key, then password prompts that always fail. The key is generated
  on first start into `decoy_contract.STATE_DIRECTORY` and kept there. Only
  `password` is offered; no channel is ever opened, so nothing runs and
  nothing is relayed. At most `SSH_MAX_TRIES` passwords per connection.
- HTTP (`http` descriptor): a router login page on GET; a POST is refused
  with 401 after its username and the length of its password are read.

Records (D6, owner Q4): one JSON line per connection in a daily segment
under `decoy_contract.RECORDS_DIRECTORY`: the time, the service, the decoy
port, the port the attacker was going to before Edge's redirect when the
kernel still knows it, the outcome, the username (printable ASCII,
escaped, at most 64 characters) and the password's length in bytes; for
SSH also each attempt's username and password length. Never the password,
never a body, never the source address. paramiko's log is discarded, so no
address reaches the journal through it either. Segments older than
`RECORD_RETENTION_DAYS` days are removed by this process at start and at
each new day.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import errno
import json
import logging
import os
import re
import signal
import socket
import stat
import struct
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import parse_qs

import paramiko

from azazel_nexus import decoy_intake, decoy_records

from . import decoy_contract as contract
from .status_snapshot import UiCopy

__all__ = [
    "RECORD_SCHEMA", "SERVICES", "Recorder", "RateLimit", "Decoy", "escape",
    "inherited_listeners", "prune", "load_host_key", "main",
]

RECORD_SCHEMA = "azazel-nexus/decoy-record/v1"
SERVICES = ("ssh", "http")
#: systemd passes the first descriptor as 3 (sd_listen_fds).
LISTEN_FDS_START = 3
CONNECTION_SECONDS = 30.0
READ_LIMIT = 4096
MAX_CONCURRENT = 32
PER_SOURCE_PER_MINUTE = 120
USERNAME_MAX = 64
SEGMENT_LIMIT = 16 * 1024 * 1024
SO_ORIGINAL_DST = 80
OUTCOMES = frozenset({"closed", "timeout", "oversize", "rate_limited", "login_refused",
                      "page_served", "handshake_dropped", "handshake_failed"})

#: Debian 13's OpenSSH identification, the host's own (without CRLF:
#: paramiko adds it).
SSH_BANNER = "SSH-2.0-OpenSSH_10.0p2 Debian-7"
#: paramiko runs one thread per SSH connection; with the main thread this
#: stays well inside the unit's `TasksMax=16`.
SSH_MAX_CONCURRENT = 8
SSH_MAX_TRIES = 6
SSH_POLL_SECONDS = 0.2
LOGIN_PAGE = (
    b"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Router Admin</title></head>"
    b"<body><h1>Router Admin</h1><form method=\"post\" action=\"/login\">"
    b"<label>User <input name=\"username\"></label> "
    b"<label>Password <input name=\"password\" type=\"password\"></label> "
    b"<button>Log in</button></form></body></html>\n"
)
REFUSED_PAGE = b"<!DOCTYPE html><html><body><p>Login failed.</p></body></html>\n"
_SEGMENT = re.compile(r"(\d{4}-\d{2}-\d{2})\.jsonl")


class Oversize(Exception):
    """The peer sent more than READ_LIMIT bytes."""


def escape(raw: bytes, limit: int) -> str:
    """Printable ASCII kept, everything else as \\xNN; at most `limit` characters."""

    out, size = [], 0
    for byte in raw:
        piece = chr(byte) if 0x20 <= byte < 0x7F and byte != 0x5C else (
            "\\\\" if byte == 0x5C else f"\\x{byte:02x}")
        if size + len(piece) > limit:
            break
        out.append(piece)
        size += len(piece)
    return "".join(out)


def _day(when: float) -> str:
    return datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d")


def prune(directory: Path, now: float, days: int = contract.RECORD_RETENTION_DAYS) -> list[str]:
    """Remove the segments older than `days` days; the names removed.

    Only names this decoy writes (`YYYY-MM-DD.jsonl`) are considered. A
    segment of day D is kept while D is within the last `days` days
    (today included), so a record lives at least `days` - 1 and at most
    `days` days.
    """

    cutoff = (datetime.fromtimestamp(now, timezone.utc).date() - timedelta(days=days - 1))
    removed = []
    for name in sorted(os.listdir(directory)):
        match = _SEGMENT.fullmatch(name)
        if not match:
            continue
        try:
            day = datetime.strptime(match.group(1), "%Y-%m-%d").date()
        except ValueError:
            continue
        if day < cutoff:
            try:
                os.unlink(directory / name)
            except FileNotFoundError:
                continue
            removed.append(name)
    return removed


class Recorder:
    """Appends one JSON line per connection to today's segment, fsynced, 0640."""

    def __init__(self, directory: Path, clock: Callable[[], float] = time.time):
        self.directory = Path(directory)
        self.clock = clock
        self._pruned_day: Optional[str] = None

    def write(self, record: dict) -> None:
        now = self.clock()
        day = _day(now)
        if day != self._pruned_day:
            prune(self.directory, now)
            self._pruned_day = day
        line = (json.dumps(record, ensure_ascii=True, sort_keys=True,
                           separators=(",", ":")) + "\n").encode("ascii")
        path = self.directory / f"{day}.jsonl"
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC
                     | os.O_NOFOLLOW, 0o640)
        try:
            if os.fstat(fd).st_size + len(line) > SEGMENT_LIMIT:
                raise OSError(errno.EFBIG, "segment full")
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)


class RateLimit:
    """At most `per_minute` connections per source in any 60 s window.

    Sources are held in memory only, to count; no record names one.
    """

    def __init__(self, per_minute: int = PER_SOURCE_PER_MINUTE,
                 clock: Callable[[], float] = time.monotonic):
        self.per_minute = per_minute
        self.clock = clock
        self.seen: dict[str, collections.deque] = {}

    def allow(self, source: str) -> bool:
        now = self.clock()
        queue = self.seen.setdefault(source, collections.deque())
        while queue and now - queue[0] >= 60.0:
            queue.popleft()
        if len(self.seen) > 4096:
            for key in [k for k, v in self.seen.items() if not v and k != source]:
                del self.seen[key]
        if len(queue) >= self.per_minute:
            return False
        queue.append(now)
        return True


class _Connection:
    """One connection's reading budget."""

    def __init__(self, reader: asyncio.StreamReader, deadline: float, limit: int = READ_LIMIT):
        self.reader = reader
        self.deadline = deadline
        self.limit = limit
        self.bytes_in = 0
        self.buffer = b""

    async def more(self) -> bytes:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise asyncio.TimeoutError
        chunk = await asyncio.wait_for(self.reader.read(1024), timeout=left)
        self.bytes_in += len(chunk)
        if self.bytes_in > self.limit:
            raise Oversize
        return chunk

    async def until(self, marker: bytes) -> Optional[bytes]:
        while marker not in self.buffer:
            chunk = await self.more()
            if not chunk:
                return None
            self.buffer += chunk
        head, _, rest = self.buffer.partition(marker)
        self.buffer = rest
        return head + marker

    async def exactly(self, count: int) -> bytes:
        while len(self.buffer) < count:
            chunk = await self.more()
            if not chunk:
                break
            self.buffer += chunk
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data


def _original_port(sock) -> Optional[int]:
    """The destination port before Edge's redirect, from conntrack (IPv4)."""

    if sock is None:
        return None
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    except OSError:
        return None
    if len(raw) < 4:
        return None
    return struct.unpack("!H", raw[2:4])[0]


def _basic(value: bytes) -> tuple[Optional[bytes], Optional[bytes]]:
    scheme, _, token = value.partition(b" ")
    if scheme.lower() != b"basic":
        return None, None
    try:
        user, _, password = base64.b64decode(token.strip(), validate=True).partition(b":")
    except ValueError:
        return None, None
    return user, password


def load_host_key(directory: Path) -> paramiko.PKey:
    """The decoy's SSH host key: read from `directory`, or made there once.

    An ECDSA P-256 key, generated on first start and written 0600 through a
    new file that is renamed into place, so a crash leaves no half key. An
    existing key must be a regular file owned by this account with no
    group or other access, or it is refused rather than used.
    """

    directory = Path(directory)
    path = directory / contract.HOST_KEY_NAME
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except FileNotFoundError:
        return _new_host_key(directory, path)
    with os.fdopen(fd, "r", encoding="ascii") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise ValueError("the host key is not this account's private file")
        return paramiko.ECDSAKey.from_private_key(handle)


def _new_host_key(directory: Path, path: Path) -> paramiko.PKey:
    key = paramiko.ECDSAKey.generate(bits=256)
    partial = directory / (contract.HOST_KEY_NAME + ".new")
    try:
        os.unlink(partial)
    except FileNotFoundError:
        pass
    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        key.write_private_key(handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(partial, path)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return key


def _password_len(password) -> int:
    if isinstance(password, str):
        return len(password.encode("utf-8", "surrogateescape"))
    return len(password)


class _Refuser(paramiko.ServerInterface):
    """Offers password authentication, refuses every attempt, opens nothing.

    Keeps each attempt's username and password length; the password itself
    is measured and dropped here, on paramiko's thread.
    """

    def __init__(self, attempts: list):
        self.attempts = attempts

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_none(self, username):
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        if len(self.attempts) < SSH_MAX_TRIES:
            self.attempts.append({
                "username": escape(str(username).encode("utf-8", "replace"), USERNAME_MAX),
                "password_len": _password_len(password),
            })
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class Decoy:
    """Accepts on the inherited listeners; `serve()` runs until `stop` is set."""

    def __init__(self, recorder: Recorder, host_key: Optional[paramiko.PKey] = None, *,
                 connection_seconds: float = CONNECTION_SECONDS,
                 max_concurrent: int = MAX_CONCURRENT, rate: Optional[RateLimit] = None,
                 clock: Callable[[], float] = time.time):
        self.recorder = recorder
        self.host_key = host_key
        self.connection_seconds = connection_seconds
        self.max_concurrent = max_concurrent
        self.rate = rate or RateLimit()
        self.clock = clock
        self.active = 0
        self.ssh_active = 0

    async def serve(self, listeners: list, stop: asyncio.Event) -> None:
        servers, accepting = [], []
        for sock, service in listeners:
            if service == "ssh":
                accepting.append(asyncio.ensure_future(self._accept_ssh(sock)))
                continue
            servers.append(await asyncio.start_server(
                lambda r, w, s=service: self.handle(r, w, s), sock=sock))
        await stop.wait()
        for task in accepting:
            task.cancel()
        for server in servers:
            server.close()
        for server in servers:
            await server.wait_closed()

    def _record(self, service: str, local, sock) -> dict:
        record = {
            "schema": RECORD_SCHEMA,
            "at": datetime.fromtimestamp(self.clock(), timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "service": service, "port": int(local[1]) if len(local) > 1 else 0,
            "outcome": "closed", "username": None, "password_len": None,
        }
        original = _original_port(sock)
        if original is not None and original != record["port"]:
            record["redirected_from_port"] = original
        return record

    def _write(self, record: dict) -> None:
        try:
            self.recorder.write(record)
        except OSError:
            print("az-decoy: record not written", file=sys.stderr)

    async def _accept_ssh(self, listener) -> None:
        """paramiko needs the connection's socket itself, so SSH is accepted here."""

        loop = asyncio.get_running_loop()
        listener.setblocking(False)
        while True:
            try:
                conn, peer = await loop.sock_accept(listener)
            except OSError:
                await asyncio.sleep(SSH_POLL_SECONDS)
                continue
            asyncio.ensure_future(self.handle_ssh(conn, peer))

    async def handle_ssh(self, conn, peer) -> None:
        """One SSH connection: handshake, failing password prompts, one record."""

        started = time.monotonic()
        try:
            local = conn.getsockname()
        except OSError:
            local = ("", 0)
        record = self._record("ssh", local, conn)
        attempts: list = []
        transport = None
        counted = False
        try:
            if (self.host_key is None or self.active >= self.max_concurrent
                    or self.ssh_active >= SSH_MAX_CONCURRENT
                    or not self.rate.allow(str(peer[0]))):
                record["outcome"] = "rate_limited"
                return
            self.active += 1
            self.ssh_active += 1
            counted = True
            conn.setblocking(True)
            conn.settimeout(self.connection_seconds)
            transport = paramiko.Transport(conn)
            transport.local_version = SSH_BANNER
            transport.add_server_key(self.host_key)
            transport.start_server(event=threading.Event(), server=_Refuser(attempts))
            deadline = started + self.connection_seconds
            while (transport.is_active() and time.monotonic() < deadline
                   and len(attempts) < SSH_MAX_TRIES):
                await asyncio.sleep(SSH_POLL_SECONDS)
            if attempts:
                record["outcome"] = "login_refused"
            elif transport.is_active():
                record["outcome"] = "timeout"
            elif transport.remote_version:
                record["outcome"] = "handshake_dropped"
        except (paramiko.SSHException, EOFError, OSError):
            record["outcome"] = "handshake_failed"
        finally:
            if transport is not None:
                transport.close()
            try:
                conn.close()
            except OSError:  # pragma: no cover - already closed
                pass
            if counted:
                self.active -= 1
                self.ssh_active -= 1
            if attempts:
                record["attempts"] = list(attempts)
                record["username"] = attempts[-1]["username"]
                record["password_len"] = attempts[-1]["password_len"]
            self._write(record)

    async def handle(self, reader, writer, service: str) -> None:
        peer = writer.get_extra_info("peername") or ("", 0)
        started = time.monotonic()
        record = self._record(service, writer.get_extra_info("sockname") or ("", 0),
                              writer.get_extra_info("socket"))
        connection = _Connection(reader, started + self.connection_seconds)
        counted = False
        try:
            if self.active >= self.max_concurrent or not self.rate.allow(str(peer[0])):
                record["outcome"] = "rate_limited"
                return
            self.active += 1
            counted = True
            await self._http(connection, writer, record)
        except asyncio.TimeoutError:
            record["outcome"] = "timeout"
        except Oversize:
            record["outcome"] = "oversize"
        except (ConnectionError, OSError):
            record["outcome"] = "closed"
        finally:
            if counted:
                self.active -= 1
            try:
                writer.close()
            except Exception:  # pragma: no cover - a closed transport
                pass
            self._write(record)

    async def _http(self, connection: _Connection, writer, record: dict) -> None:
        head = await connection.until(b"\r\n\r\n")
        if head is None:
            return
        lines = head[:-4].split(b"\r\n")
        method = lines[0].split(b" ", 1)[0].upper() if lines and lines[0] else b""
        headers = {}
        for raw in lines[1:]:
            name, separator, value = raw.partition(b":")
            if separator:
                headers[name.strip().lower()] = value.strip()
        user, password = _basic(headers.get(b"authorization", b""))
        if method == b"POST":
            try:
                length = int(headers.get(b"content-length", b"0") or 0)
            except ValueError:
                length = 0
            if length < 0 or length > connection.limit:
                raise Oversize
            body = await connection.exactly(length)
            form = parse_qs(body.decode("latin-1"), keep_blank_values=True)
            for key in ("username", "user"):
                if key in form:
                    user = form[key][0].encode("latin-1")
                    break
            for key in ("password", "pass"):
                if key in form:
                    password = form[key][0].encode("latin-1")
                    break
            status, page, outcome = b"401 Unauthorized", REFUSED_PAGE, "login_refused"
        else:
            status, page, outcome = b"200 OK", LOGIN_PAGE, "page_served"
        if user is not None:
            record["username"] = escape(user, USERNAME_MAX)
        if password is not None:
            record["password_len"] = len(password)
            if outcome == "page_served":
                outcome = "login_refused"
                status, page = b"401 Unauthorized", REFUSED_PAGE
        password = None
        writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Type: text/html; charset=utf-8\r\n"
                     b"Content-Length: " + str(len(page)).encode() +
                     b"\r\nConnection: close\r\n\r\n" + page)
        await writer.drain()
        record["outcome"] = outcome


def inherited_listeners(environ=os.environ, pid: Optional[int] = None) -> list:
    """The listeners systemd passed (`LISTEN_FDS`), each with its service name.

    Exactly the two named descriptors, `ssh` and `http`, or nothing: a
    descriptor with another name, a count other than two or a `LISTEN_PID`
    that is not this process refuses.
    """

    if environ.get("LISTEN_PID") != str(os.getpid() if pid is None else pid):
        raise ValueError("no listeners passed to this process")
    names = environ.get("LISTEN_FDNAMES", "").split(":")
    if environ.get("LISTEN_FDS") != "2" or sorted(names) != sorted(SERVICES):
        raise ValueError("the decoy takes exactly its ssh and http listeners")
    listeners = []
    for index, name in enumerate(names):
        descriptor = LISTEN_FDS_START + index
        listeners.append((socket.socket(fileno=descriptor), name))
    return listeners


def main(argv: Optional[list[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv:
        print("usage: az-decoy", file=sys.stderr)
        return 2
    try:
        listeners = inherited_listeners()
    except ValueError:
        print("az-decoy: refused: listeners", file=sys.stderr)
        return 1
    directory = Path(contract.RECORDS_DIRECTORY)
    try:
        prune(directory, time.time())
    except OSError:
        print("az-decoy: refused: records directory", file=sys.stderr)
        return 1
    try:
        host_key = load_host_key(Path(contract.STATE_DIRECTORY))
    except (OSError, ValueError, paramiko.SSHException):
        print("az-decoy: refused: host key", file=sys.stderr)
        return 1
    _quiet_paramiko()
    return asyncio.run(_serve(Decoy(Recorder(directory), host_key), listeners))


def _quiet_paramiko() -> None:
    """paramiko's log can name a peer; none of it reaches the journal."""

    log = logging.getLogger("paramiko")
    log.addHandler(logging.NullHandler())
    log.propagate = False


def write_counts_copy(copy: UiCopy, directory: Path, now: float) -> bool:
    """The UI's copy of the counts, and nothing else (owner decision 2026-12-13).

    The UI cannot read the records directory, so the decoy, which owns it,
    writes `decoy_records.ui_copy_body`: counts, a status and a time. No
    username, password length or single record leaves the directory.
    """

    try:
        body = decoy_records.ui_copy_body(now, directory)
    except Exception:  # noqa: BLE001 - the UI's copy never stops the decoy
        return False
    return copy.write(body)


def write_intake_copy(copy: UiCopy, directory: Path, now: float) -> bool:
    """The intake's file of the newest contacts, without usernames (ADR-0029 D6, Q12, Q13).

    The decoy opens no socket (D3); the intake reads this file through its
    own group. Time, service, port, outcome, redirected and password
    lengths only. A failed write never stops the decoy.
    """

    try:
        body = decoy_intake.contacts_body(now, directory)
    except Exception:  # noqa: BLE001 - the intake's copy never stops the decoy
        return False
    return copy.write(body)


async def _write_counts_until(stop: asyncio.Event, copy: UiCopy, directory: Path,
                              interval: float = decoy_records.UI_COPY_INTERVAL_S,
                              intake: Optional[UiCopy] = None) -> None:
    while not stop.is_set():
        now = time.time()
        await asyncio.to_thread(write_counts_copy, copy, directory, now)
        if intake is not None:
            await asyncio.to_thread(write_intake_copy, intake, directory, now)
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass


async def _serve(decoy: Decoy, listeners: list) -> int:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for number in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(number, stop.set)
    copy = UiCopy(Path(decoy_records.UI_COPY_LEAF) / decoy_records.UI_COPY_NAME, name="az-decoy")
    intake = UiCopy(Path(decoy_intake.LEAF) / decoy_intake.NAME, name="az-decoy")
    counts = asyncio.ensure_future(_write_counts_until(stop, copy, decoy.recorder.directory,
                                                       intake=intake))
    await decoy.serve(listeners, stop)
    await counts
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
