#!/usr/bin/env python3
"""Hand flows that Azazel-Edge redirected into the isolated decoy.

Edge redirects a detected source's flow to a local port of the gateway
(12222 for SSH, 18080 for HTTP). This relay is the only thing listening there.
It connects to the decoy in its own network namespace, first sends a PROXY v1
line with the attacker's address and the port the attacker was going to, then
copies bytes both ways. It decides nothing and changes no rule: Edge chose the
flow and Edge removes the redirect when the lease ends.

Connections from the gateway itself (Edge's reachability probe, the evidence
check) are accepted and closed without reaching the decoy.
"""

from __future__ import annotations

import argparse
import asyncio
import signal
import socket
import struct
import sys
import time
from typing import Optional

SO_ORIGINAL_DST = 80
IDLE_SECONDS = 60.0
TOTAL_SECONDS = 600.0
MAX_CONCURRENT = 32
CHUNK = 4096


def original_dst(sock) -> Optional[tuple[str, int]]:
    if sock is None or sock.family != socket.AF_INET:
        return None
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    except OSError:
        return None
    return socket.inet_ntoa(raw[4:8]), struct.unpack("!H", raw[2:4])[0]


def local_addresses() -> set[str]:
    found = {"127.0.0.1"}
    try:
        import subprocess
        out = subprocess.run(["/usr/sbin/ip", "-4", "-o", "addr", "show"], capture_output=True,
                             text=True, timeout=5).stdout
        for line in out.splitlines():
            parts = line.split()
            if "inet" in parts:
                found.add(parts[parts.index("inet") + 1].split("/")[0])
    except (OSError, ValueError):
        pass
    return found


class Relay:
    def __init__(self, decoy: str, routes: dict[int, int]):
        self.decoy = decoy
        self.routes = routes
        self.active = 0
        self.own = local_addresses()
        self.own_at = time.monotonic()

    async def handle(self, reader, writer, listen_port: int) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        sock = writer.get_extra_info("socket")
        original = original_dst(sock)
        if time.monotonic() - self.own_at > 30:
            self.own, self.own_at = local_addresses(), time.monotonic()
        if peer[0] in self.own or peer[0].startswith("127.") or self.active >= MAX_CONCURRENT:
            writer.close()
            return
        decoy_port = self.routes[listen_port]
        dport = original[1] if original else listen_port
        dst = original[0] if original else "0.0.0.0"
        self.active += 1
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(self.decoy, decoy_port), 5)
        except (OSError, asyncio.TimeoutError):
            self.active -= 1
            writer.close()
            return
        up_w.write(f"PROXY TCP4 {peer[0]} {dst} {peer[1]} {dport}\r\n".encode("ascii"))
        try:
            await asyncio.wait_for(asyncio.gather(self._pipe(reader, up_w), self._pipe(up_r, writer)),
                                   TOTAL_SECONDS)
        except (asyncio.TimeoutError, OSError):
            pass
        finally:
            self.active -= 1
            for w in (writer, up_w):
                try:
                    w.close()
                except Exception:
                    pass

    @staticmethod
    async def _pipe(src, dst) -> None:
        try:
            while True:
                data = await asyncio.wait_for(src.read(CHUNK), IDLE_SECONDS)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except (asyncio.TimeoutError, OSError):
            pass
        finally:
            try:
                dst.close()
            except Exception:
                pass


def _route(text: str) -> tuple[int, int]:
    a, _, b = text.partition(":")
    return int(a), int(b)


async def run(args) -> int:
    relay = Relay(args.decoy, dict(args.route))
    servers = []
    for listen_port in relay.routes:
        servers.append(await asyncio.start_server(
            lambda r, w, p=listen_port: relay.handle(r, w, p), args.listen, listen_port))
    print(f"decoy-relay: {args.listen} {sorted(relay.routes.items())} -> {args.decoy}", file=sys.stderr)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    for s in servers:
        s.close()
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--listen", default="0.0.0.0")
    p.add_argument("--decoy", default="10.255.0.2")
    p.add_argument("--route", type=_route, action="append", default=[],
                   help="LISTEN:DECOY_PORT, e.g. 12222:22")
    args = p.parse_args(argv)
    if not args.route:
        args.route = [(12222, 22), (18080, 80)]
    return asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())
