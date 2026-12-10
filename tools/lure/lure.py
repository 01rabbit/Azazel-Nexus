#!/usr/bin/env python3
"""Azazel lure: a small low-interaction listener on the gateway's AP side.

It offers a telnet-like login and a fake router admin page, and records one
JSON line per connection. It never runs a command, never proxies, never touches
the firewall and never blocks anyone: Edge alone decides and enforces. A
password is never stored, only its length.

Usage:
    lure.py --listen 172.16.0.254 [--telnet-port 2323] [--http-port 8081]
            [--events /var/lib/azazel/lure/events.jsonl]
    lure.py --summary [--events PATH]
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import collections
import json
import os
import signal
import socket
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import parse_qs

EVENT_SCHEMA = "azazel-lure/event/v1"
SUMMARY_SCHEMA = "azazel-lure/summary/v1"
DEFAULT_LISTEN = "172.16.0.254"
DEFAULT_TELNET_PORT = 2323
DEFAULT_HTTP_PORT = 8081
DEFAULT_EVENTS = Path("/var/lib/azazel/lure/events.jsonl")

CONNECTION_SECONDS = 10.0
READ_LIMIT = 4096
MAX_CONCURRENT = 32
PER_SOURCE_PER_MINUTE = 20
ROTATE_BYTES = 5 * 1024 * 1024
USERNAME_MAX = 64
FIELD_MAX = 200

#: What the decoy SSH says first. The handshake never completes (no key exchange
#: is implemented), so a client or a brute-force tool records the attempt and fails.
SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n"
SO_ORIGINAL_DST = 80
SERVICES = ("telnet", "http", "ssh")
TELNET_BANNER = b"\r\nlogin: "
TELNET_PASSWORD = b"Password: "
TELNET_REFUSAL = b"Login incorrect\r\n"

LOGIN_PAGE = (
    b"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Router Admin</title></head>"
    b"<body><h1>Router Admin</h1><form method=\"post\" action=\"/login\">"
    b"<label>User <input name=\"username\"></label> "
    b"<label>Password <input name=\"password\" type=\"password\"></label> "
    b"<button>Log in</button></form></body></html>\n"
)
UNAUTHORIZED_PAGE = b"<!DOCTYPE html><html><body><p>Login failed.</p></body></html>\n"


class Oversize(Exception):
    """The peer sent more than READ_LIMIT bytes."""


def escape(raw, limit: int) -> str:
    """Printable ASCII kept, everything else as \\xNN; at most `limit` characters."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "surrogateescape")
    out = []
    size = 0
    for byte in raw:
        piece = chr(byte) if 0x20 <= byte < 0x7F and byte != 0x5C else (
            "\\\\" if byte == 0x5C else f"\\x{byte:02x}")
        if size + len(piece) > limit:
            break
        out.append(piece)
        size += len(piece)
    return "".join(out)


def strip_telnet(raw: bytes) -> bytes:
    """Drop telnet IAC negotiation (IAC cmd opt, and IAC SB ... IAC SE)."""
    out = bytearray()
    i = 0
    while i < len(raw):
        b = raw[i]
        if b != 0xFF:
            out.append(b)
            i += 1
            continue
        if i + 1 < len(raw) and raw[i + 1] == 0xFF:
            out.append(0xFF)
            i += 2
            continue
        if i + 1 < len(raw) and raw[i + 1] == 0xFA:
            end = raw.find(b"\xff\xf0", i + 2)
            i = len(raw) if end < 0 else end + 2
            continue
        i += 3 if i + 1 < len(raw) and 0xFB <= raw[i + 1] <= 0xFE else 2
    return bytes(out)


def utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Recorder:
    """Appends one JSON line per event, fsynced, 0640; keeps one rotated file."""

    def __init__(self, path: Path, rotate_bytes: int = ROTATE_BYTES):
        self.path = Path(path)
        self.rotate_bytes = rotate_bytes

    def write(self, event: dict) -> None:
        line = (json.dumps(event, ensure_ascii=True, sort_keys=True) + "\n").encode("ascii")
        try:
            if self.path.stat().st_size + len(line) > self.rotate_bytes:
                os.replace(self.path, self.path.with_name(self.path.name + ".1"))
        except FileNotFoundError:
            pass
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o640)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)


class RateLimit:
    """At most `per_minute` connections per source in any 60 s window."""

    def __init__(self, per_minute: int = PER_SOURCE_PER_MINUTE, clock: Callable[[], float] = time.monotonic):
        self.per_minute = per_minute
        self.clock = clock
        self.seen: dict[str, collections.deque] = {}

    def allow(self, src: str) -> bool:
        now = self.clock()
        q = self.seen.setdefault(src, collections.deque())
        while q and now - q[0] >= 60.0:
            q.popleft()
        if len(self.seen) > 4096:
            for key in [k for k, v in self.seen.items() if not v and k != src]:
                del self.seen[key]
        if len(q) >= self.per_minute:
            return False
        q.append(now)
        return True


class _Conn:
    """One connection's reading budget and bookkeeping."""

    def __init__(self, reader: asyncio.StreamReader, deadline: float, limit: int):
        self.reader = reader
        self.deadline = deadline
        self.limit = limit
        self.bytes_in = 0
        self.buffer = b""

    async def _more(self) -> bytes:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise asyncio.TimeoutError
        chunk = await asyncio.wait_for(self.reader.read(1024), timeout=left)
        self.bytes_in += len(chunk)
        if self.bytes_in > self.limit:
            raise Oversize
        return chunk

    async def until(self, marker: bytes) -> Optional[bytes]:
        """Bytes up to and including `marker`; None on EOF."""
        while marker not in self.buffer:
            chunk = await self._more()
            if not chunk:
                return None
            self.buffer += chunk
        head, _, rest = self.buffer.partition(marker)
        self.buffer = rest
        return head + marker

    async def exactly(self, n: int) -> bytes:
        while len(self.buffer) < n:
            chunk = await self._more()
            if not chunk:
                break
            self.buffer += chunk
        data, self.buffer = self.buffer[:n], self.buffer[n:]
        return data


class Lure:
    """The two listeners. `start()` binds, `close()` stops."""

    def __init__(self, listen: str = DEFAULT_LISTEN, telnet_port: int = DEFAULT_TELNET_PORT,
                 http_port: int = DEFAULT_HTTP_PORT, events: Path = DEFAULT_EVENTS, *,
                 connection_seconds: float = CONNECTION_SECONDS, read_limit: int = READ_LIMIT,
                 max_concurrent: int = MAX_CONCURRENT, per_minute: int = PER_SOURCE_PER_MINUTE,
                 rotate_bytes: int = ROTATE_BYTES, clock: Callable[[], float] = time.time):
        self.listen = listen
        self.telnet_port = telnet_port
        self.http_port = http_port
        self.recorder = Recorder(events, rotate_bytes)
        self.connection_seconds = connection_seconds
        self.read_limit = read_limit
        self.max_concurrent = max_concurrent
        self.active = 0
        self.rate = RateLimit(per_minute)
        self.clock = clock
        self.servers: list[asyncio.AbstractServer] = []
        self.proxy_protocol = False
        self.defaults = True
        self.socket_activated = False
        self.inherited: list = []

    async def start(self, extra: tuple = ()) -> tuple[int, int]:
        """Bind both listeners, and the decoy listeners in `extra`
        ((address, port, service), the targets Edge redirects to); return the
        bound (telnet, http) ports."""
        self.servers = []
        if self.defaults:
            self.servers.append(await asyncio.start_server(lambda r, w: self._serve(r, w, "telnet"),
                                                           self.listen, self.telnet_port))
            self.servers.append(await asyncio.start_server(lambda r, w: self._serve(r, w, "http"),
                                                           self.listen, self.http_port))
        for address, port, service in extra:
            self.servers.append(await asyncio.start_server(
                lambda r, w, svc=service: self._serve(r, w, svc), address, port))
        for sock, service in self.inherited:
            self.servers.append(await asyncio.start_server(
                lambda r, w, svc=service: self._serve(r, w, svc), sock=sock))
        if not self.defaults:
            return 0, 0
        return self.servers[0].sockets[0].getsockname()[1], self.servers[1].sockets[0].getsockname()[1]

    async def close(self) -> None:
        for server in self.servers:
            server.close()
        for server in self.servers:
            await server.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, service: str) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        local = writer.get_extra_info("sockname") or ("?", 0)
        started = time.monotonic()
        event = {
            "schema": EVENT_SCHEMA, "at": utc(self.clock()), "service": service,
            "src": str(peer[0]), "sport": int(peer[1]), "dst_port": int(local[1]),
            "bytes_in": 0, "duration_ms": 0, "outcome": "closed",
            "username": None, "password_len": None, "http": None,
        }
        if self.socket_activated and (event["src"].startswith("127.") or event["src"] == str(local[0])):
            # The gateway itself (Edge's reachability probe, the evidence
            # check): answer, record nothing.
            try:
                if service == "ssh":
                    writer.write(SSH_BANNER)
                    await writer.drain()
            finally:
                writer.close()
            return
        original = _original_dst(writer.get_extra_info("socket"))
        if original and original[1] != event["dst_port"]:
            # Edge redirected this flow here: say where the attacker was going.
            event["redirected_from_port"] = original[1]
            event["via"] = "edge_redirect"
        conn = _Conn(reader, started + self.connection_seconds, self.read_limit)
        if self.proxy_protocol:
            # Behind the relay: the first line names the attacker and the port
            # the attacker was going to before Edge redirected the flow.
            try:
                header = await conn.until(b"\r\n")
            except (asyncio.TimeoutError, Oversize):
                header = None
            parsed = _proxy_v1(header)
            if parsed is None:
                event["outcome"] = "bad_relay_header"
                writer.close()
                self.recorder.write(event)
                return
            event["src"], event["sport"], event["redirected_from_port"] = parsed
            event["via"] = "edge_redirect"
            if event["src"].startswith("127."):
                # The gateway's own separation check: answer, record nothing.
                writer.write(SSH_BANNER if service == "ssh" else b"")
                await writer.drain()
                writer.close()
                return
            conn.bytes_in = 0
        counted = False
        try:
            if self.active >= self.max_concurrent or not self.rate.allow(event["src"]):
                event["outcome"] = "rate_limited"
                return
            self.active += 1
            counted = True
            if service == "telnet":
                await self._telnet(conn, writer, event)
            elif service == "ssh":
                await self._ssh(conn, writer, event)
            else:
                await self._http(conn, writer, event)
        except asyncio.TimeoutError:
            event["outcome"] = "timeout"
        except Oversize:
            event["outcome"] = "oversize"
        except (ConnectionError, OSError):
            event["outcome"] = "closed"
        finally:
            if counted:
                self.active -= 1
            event["bytes_in"] = conn.bytes_in
            event["duration_ms"] = int((time.monotonic() - started) * 1000)
            try:
                writer.close()
            except Exception:
                pass
            try:
                self.recorder.write(event)
            except OSError as error:
                print(f"lure: cannot record: {error.strerror}", file=sys.stderr)

    async def _telnet(self, conn: _Conn, writer: asyncio.StreamWriter, event: dict) -> None:
        writer.write(TELNET_BANNER)
        await writer.drain()
        line = await conn.until(b"\n")
        if line is None:
            return
        event["username"] = escape(strip_telnet(line).rstrip(b"\r\n\x00"), USERNAME_MAX)
        writer.write(TELNET_PASSWORD)
        await writer.drain()
        line = await conn.until(b"\n")
        if line is None:
            return
        event["password_len"] = len(strip_telnet(line).rstrip(b"\r\n\x00"))
        writer.write(TELNET_REFUSAL)
        await writer.drain()

    async def _ssh(self, conn: _Conn, writer: asyncio.StreamWriter, event: dict) -> None:
        """Banner, the client's identification line, then its first packet
        (the key exchange offer) is read and the connection dropped."""
        writer.write(SSH_BANNER)
        await writer.drain()
        line = await conn.until(b"\n")
        if line is None:
            return
        event["ssh"] = {"client": escape(line.rstrip(b"\r\n"), FIELD_MAX)}
        try:
            await asyncio.wait_for(conn._more(), timeout=2)
        except (asyncio.TimeoutError, Oversize):
            pass

    async def _http(self, conn: _Conn, writer: asyncio.StreamWriter, event: dict) -> None:
        head = await conn.until(b"\r\n\r\n")
        if head is None:
            return
        lines = head[:-4].split(b"\r\n")
        parts = lines[0].split(b" ")
        method = parts[0] if parts else b""
        path = parts[1] if len(parts) > 1 else b""
        headers = {}
        for raw in lines[1:]:
            name, sep, value = raw.partition(b":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        event["http"] = {"method": escape(method, 16), "path": escape(path, FIELD_MAX),
                         "user_agent": escape(headers.get(b"user-agent", b""), FIELD_MAX)}
        user, password = _basic(headers.get(b"authorization", b""))
        if method.upper() == b"POST":
            try:
                length = int(headers.get(b"content-length", b"0") or 0)
            except ValueError:
                length = 0
            if length > conn.limit:
                raise Oversize
            body = await conn.exactly(max(0, length))
            form = parse_qs(body.decode("latin-1"), keep_blank_values=True)
            for key in ("username", "user"):
                if key in form:
                    user = form[key][0].encode("latin-1")
                    break
            for key in ("password", "pass"):
                if key in form:
                    password = form[key][0].encode("latin-1")
                    break
            status, page = b"401 Unauthorized", UNAUTHORIZED_PAGE
        else:
            status, page = b"200 OK", LOGIN_PAGE
        if user is not None:
            event["username"] = escape(user, USERNAME_MAX)
        if password is not None:
            event["password_len"] = len(password)
        writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Type: text/html; charset=utf-8\r\n"
                     b"Content-Length: " + str(len(page)).encode() + b"\r\nConnection: close\r\n\r\n" + page)
        await writer.drain()


class SshDecoy:
    """A real SSH handshake with password prompts that always fail (paramiko).

    Like OpenCanary's ssh module: the attacker gets the host's banner, a host
    key and "Permission denied" for every password; the decoy records the
    usernames tried and each password's length (never the password). Runs on
    its own threads beside the asyncio listeners, on the socket systemd
    passed for "ssh"."""

    MAX_TRIES = 6

    def __init__(self, lure: "Lure", banner: str):
        import paramiko  # optional: only the upstream decoy needs it
        self.paramiko = paramiko
        self.lure = lure
        self.banner = banner
        self.key = paramiko.ECDSAKey.generate()
        self.lock = threading.Lock()

    def serve_forever(self, sock: socket.socket) -> None:
        sock.setblocking(True)
        while True:
            try:
                conn, peer = sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn, peer), daemon=True).start()

    def _one(self, conn: socket.socket, peer) -> None:
        paramiko = self.paramiko
        lure = self.lure
        local = conn.getsockname()
        event = {
            "schema": EVENT_SCHEMA, "at": utc(lure.clock()), "service": "ssh",
            "src": str(peer[0]), "sport": int(peer[1]), "dst_port": int(local[1]),
            "bytes_in": 0, "duration_ms": 0, "outcome": "closed",
            "username": None, "password_len": None, "http": None,
        }
        started = time.monotonic()
        if event["src"].startswith("127.") or event["src"] == str(local[0]):
            try:
                conn.sendall((self.banner + "\r\n").encode())
            except OSError:
                pass
            conn.close()
            return
        original = _original_dst(conn)
        if original and original[1] != event["dst_port"]:
            event["redirected_from_port"] = original[1]
            event["via"] = "edge_redirect"
        with self.lock:
            allowed = lure.active < lure.max_concurrent and lure.rate.allow(event["src"])
            if allowed:
                lure.active += 1
        if not allowed:
            event["outcome"] = "rate_limited"
            conn.close()
            lure.recorder.write(event)
            return
        tries: list = []
        decoy = self

        class Server(paramiko.ServerInterface):
            def get_allowed_auths(self, username):
                return "password"

            def check_auth_none(self, username):
                return paramiko.AUTH_FAILED

            def check_auth_publickey(self, username, key):
                return paramiko.AUTH_FAILED

            def check_auth_password(self, username, password):
                tries.append((escape(username.encode("utf-8", "replace"), FIELD_MAX), len(password)))
                return paramiko.AUTH_FAILED

        transport = None
        try:
            conn.settimeout(lure.connection_seconds)
            transport = paramiko.Transport(conn)
            transport.local_version = decoy.banner
            transport.add_server_key(decoy.key)
            transport.start_server(server=Server())
            deadline = started + lure.connection_seconds
            while transport.is_active() and time.monotonic() < deadline and len(tries) < self.MAX_TRIES:
                time.sleep(0.2)
            event["outcome"] = "login_refused" if tries else "closed"
            event["ssh"] = {"client": escape((transport.remote_version or "").encode(), FIELD_MAX),
                            "attempts": len(tries),
                            "usernames": sorted({u for u, _ in tries})[:5]}
            if tries:
                event["username"] = tries[-1][0]
                event["password_len"] = tries[-1][1]
        except Exception as exc:  # a scanner hanging up mid-handshake is normal
            event["outcome"] = "handshake_failed"
            event["ssh"] = {"error": type(exc).__name__}
        finally:
            if transport is not None:
                transport.close()
            conn.close()
            event["duration_ms"] = int((time.monotonic() - started) * 1000)
            with self.lock:
                lure.active -= 1
            lure.recorder.write(event)


def inherited_sockets(environ=os.environ) -> list[tuple[socket.socket, str]]:
    """Listening sockets passed by systemd (LISTEN_FDS, LISTEN_FDNAMES = service).

    The decoy runs in a network namespace with nothing but loopback; systemd
    opens the listening sockets on the gateway and hands them over, so the
    decoy can answer a redirected flow and can open nothing itself."""
    if environ.get("LISTEN_PID") != str(os.getpid()):
        return []
    count = int(environ.get("LISTEN_FDS", "0"))
    names = environ.get("LISTEN_FDNAMES", "").split(":")
    found = []
    for i in range(count):
        service = names[i] if i < len(names) and names[i] in SERVICES else "http"
        found.append((socket.socket(fileno=3 + i), service))
    return found


def _proxy_v1(line: Optional[bytes]) -> Optional[tuple[str, int, int]]:
    """`PROXY TCP4 <src> <dst> <sport> <dport>` -> (src, sport, dport)."""
    if not line:
        return None
    parts = line.rstrip(b"\r\n").split(b" ")
    if len(parts) != 6 or parts[0] != b"PROXY" or parts[1] != b"TCP4":
        return None
    try:
        src = socket.inet_ntoa(socket.inet_aton(parts[2].decode("ascii")))
        sport, dport = int(parts[4]), int(parts[5])
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not (0 < sport < 65536 and 0 < dport < 65536):
        return None
    return src, sport, dport


def _original_dst(sock) -> Optional[tuple[str, int]]:
    """The destination before an iptables/nftables REDIRECT (Linux, IPv4)."""
    if sock is None or sock.family != socket.AF_INET:
        return None
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    except OSError:
        return None
    return socket.inet_ntoa(raw[4:8]), struct.unpack("!H", raw[2:4])[0]


def _basic(value: bytes) -> tuple[Optional[bytes], Optional[bytes]]:
    scheme, _, token = value.partition(b" ")
    if scheme.lower() != b"basic":
        return None, None
    try:
        user, _, password = base64.b64decode(token.strip(), validate=True).partition(b":")
    except (ValueError, base64.binascii.Error):
        return None, None
    return user, password


def read_events(path: Path) -> list[dict]:
    """Events from the rotated file then the current one; unreadable lines skipped."""
    path = Path(path)
    events = []
    for candidate in (path.with_name(path.name + ".1"), path):
        try:
            with open(candidate, "rb") as stream:
                for line in stream:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(row, dict) and row.get("schema") == EVENT_SCHEMA:
                        events.append(row)
        except FileNotFoundError:
            continue
    return events


def _when(row: dict) -> Optional[float]:
    try:
        return datetime.strptime(row["at"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()
    except (KeyError, TypeError, ValueError):
        return None


def summary(path: Path = DEFAULT_EVENTS, now: Optional[float] = None,
            self_sources: tuple = (DEFAULT_LISTEN,)) -> dict:
    """Counts and the latest events, for the console. Reads only.

    Contacts from the gateway's own address are the operator's self-tests:
    they are counted apart (``last_24h_self``) so they do not read as an intruder.
    """
    now = time.time() if now is None else now
    events = read_events(path)
    times = [_when(e) for e in events]
    own = set(self_sources)
    by_service = collections.Counter(e.get("service") for e in events)
    sources = collections.Counter(e.get("src") for e in events)
    return {
        "schema": SUMMARY_SCHEMA,
        "total": len(events),
        "last_24h": sum(1 for t in times if t is not None and now - t < 86400),
        "last_hour": sum(1 for t in times if t is not None and now - t < 3600),
        "last_24h_self": sum(1 for e, t in zip(events, times)
                             if t is not None and now - t < 86400 and e.get("src") in own),
        "self_sources": sorted(own),
        "redirected_24h": sum(1 for e, t in zip(events, times)
                              if t is not None and now - t < 86400 and e.get("redirected_from_port")),
        "by_service": {k: v for k, v in sorted(by_service.items()) if k},
        "top_sources": [{"src": s, "count": c} for s, c in sources.most_common(5)],
        "latest": events[-10:][::-1],
    }


async def _run(args) -> int:
    lure = Lure(args.listen, args.telnet_port, args.http_port, args.events,
                connection_seconds=args.connection_seconds)
    lure.proxy_protocol = args.proxy_protocol
    lure.defaults = not args.decoys_only
    lure.inherited = inherited_sockets()
    lure.socket_activated = bool(lure.inherited)
    lure.rate = RateLimit(args.per_minute)
    if args.ssh_auth:
        decoy = SshDecoy(lure, args.ssh_banner)
        for sock, service in [x for x in lure.inherited if x[1] == "ssh"]:
            lure.inherited.remove((sock, service))
            threading.Thread(target=decoy.serve_forever, args=(sock,), daemon=True).start()
    await lure.start(tuple(args.decoy))
    print("lure: listening on " + ", ".join(
        f"{s.sockets[0].getsockname()[0]}:{s.sockets[0].getsockname()[1]}" for s in lure.servers), file=sys.stderr)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    await lure.close()
    return 0


def _decoy_spec(text: str) -> tuple[str, int, str]:
    host_port = text.rsplit(":", 2)
    if len(host_port) != 3 or host_port[2] not in SERVICES or not host_port[1].isdigit():
        raise argparse.ArgumentTypeError("ADDRESS:PORT:SERVICE (service: ssh, http, telnet)")
    return host_port[0], int(host_port[1]), host_port[2]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Azazel lure (records only; never blocks)")
    parser.add_argument("--listen", default=DEFAULT_LISTEN)
    parser.add_argument("--telnet-port", type=int, default=DEFAULT_TELNET_PORT)
    parser.add_argument("--http-port", type=int, default=DEFAULT_HTTP_PORT)
    parser.add_argument("--events", type=Path, default=DEFAULT_EVENTS)
    parser.add_argument("--decoy", type=_decoy_spec, action="append", default=[],
                        help="ADDRESS:PORT:SERVICE, a target Edge redirects to (service: ssh, http, telnet)")
    parser.add_argument("--decoys-only", action="store_true", help="only the --decoy listeners")
    parser.add_argument("--proxy-protocol", action="store_true",
                        help="each connection starts with a PROXY v1 line from the relay")
    parser.add_argument("--connection-seconds", type=float, default=CONNECTION_SECONDS)
    parser.add_argument("--per-minute", type=int, default=PER_SOURCE_PER_MINUTE,
                        help="connections recorded per source per minute")
    parser.add_argument("--ssh-auth", action="store_true",
                        help="inherited ssh socket: full handshake and failing password prompts (paramiko)")
    parser.add_argument("--ssh-banner", default=SSH_BANNER.decode().strip(),
                        help="the identification line the ssh decoy sends")
    parser.add_argument("--summary", action="store_true", help="print a JSON summary of the events and exit")
    args = parser.parse_args(argv)
    if args.summary:
        print(json.dumps(summary(args.events), ensure_ascii=False, sort_keys=True))
        return 0
    return asyncio.run(_run(args))


if __name__ == "__main__":
    sys.exit(main())
