"""`az-decoy`: answers flows Edge redirected, and records them (ADR-0029 D3, D6).

Runs as `azlure` with no capability, `AF_UNIX` only and `PrivateNetwork=yes`:
its own network namespace holds nothing but loopback. It makes no socket
of its own. systemd passes only the HTTP listener on port 18080.
It can open no connection, runs no command, relays nothing and changes
nothing on the host.

- HTTP (`http` descriptor): a router login page on GET; a POST is refused
  with 401 after its username and the length of its password are read.

Records (D6, owner Q4): one JSON line per connection in a daily segment
under `decoy_contract.RECORDS_DIRECTORY`: the time, the service, the decoy
port, the port the attacker was going to before Edge's redirect when the
kernel still knows it, the outcome, the username (printable ASCII,
escaped, at most 64 characters) and the password length, never the password,
body or source address. Segments older than
`RECORD_RETENTION_DAYS` days are removed by this process at start and at
each new day.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import errno
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import parse_qs


from azazel_nexus import decoy_intake, decoy_records

from . import decoy_contract as contract
from .status_snapshot import UiCopy

__all__ = [
    "RECORD_SCHEMA", "SERVICES", "Recorder", "RateLimit", "Decoy", "escape",
    "inherited_listeners", "prune", "main",
]

RECORD_SCHEMA = "azazel-nexus/decoy-record/v1"
SERVICES = ("http",)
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


class Decoy:
    """Accepts on the inherited listeners; `serve()` runs until `stop` is set."""

    def __init__(self, recorder: Recorder, *,
                 connection_seconds: float = CONNECTION_SECONDS,
                 max_concurrent: int = MAX_CONCURRENT, rate: Optional[RateLimit] = None,
                 clock: Callable[[], float] = time.time):
        self.recorder = recorder
        self.connection_seconds = connection_seconds
        self.max_concurrent = max_concurrent
        self.rate = rate or RateLimit()
        self.clock = clock
        self.active = 0

    async def serve(self, listeners: list, stop: asyncio.Event) -> None:
        if [name for _, name in listeners] != list(SERVICES):
            raise ValueError("expected only HTTP")
        async with await asyncio.start_server(
                lambda r, w: self.handle(r, w, "http"), sock=listeners[0][0]):
            await stop.wait()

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

    Require exactly one HTTP descriptor for this process.
    """

    if environ.get("LISTEN_PID") != str(os.getpid() if pid is None else pid):
        raise ValueError("no listeners passed to this process")
    names = environ.get("LISTEN_FDNAMES", "").split(":")
    if environ.get("LISTEN_FDS") != "1" or tuple(names) != SERVICES:
        raise ValueError("expected only HTTP")
    sock = socket.socket(fileno=LISTEN_FDS_START)
    try:
        address = sock.getsockname()
        if (not isinstance(address, tuple) or len(address) not in (2, 4)
                or not isinstance(address[0], str)
                or ipaddress.ip_address(address[0]).version != (4 if len(address) == 2 else 6)
                or address[1] != contract.HTTP_PORT
                or sock.type != socket.SOCK_STREAM
                or not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise ValueError("wrong HTTP listener")
    except (OSError, ValueError):
        sock.close()
        raise ValueError("invalid HTTP listener") from None
    return [(sock, "http")]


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
    return asyncio.run(_serve(Decoy(Recorder(directory)), listeners))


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
