#!/usr/bin/env python3
"""Write Azazel-Edge's decoy separation evidence, only when it is true.

Edge refuses to redirect without /run/azazel-edge/decoy-separation.json from
this boot, at most ten minutes old. This check writes it only after it has
seen, this minute:

  - the decoy process (azazel-lure-decoy) running in a network namespace that
    is not the host's;
  - the relay accepting on the upstream address at each decoy port (the path
    a redirected flow takes);
  - the decoy answering from inside its namespace.

Otherwise it removes the file, so Edge refuses (fails closed).
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time

OUT = "/run/azazel-edge/decoy-separation.json"
PORTS = (12222, 18080)
DECOY = ("10.255.0.2", 22)


def wan() -> tuple[str, str]:
    env = open("/etc/azazel-edge-decoy/edge.env", encoding="ascii").read()
    iface = env.strip().split("=", 1)[1]
    out = subprocess.run(["/usr/sbin/ip", "-4", "-o", "addr", "show", "dev", iface],
                         capture_output=True, text=True, timeout=5).stdout.split()
    return iface, out[out.index("inet") + 1].split("/")[0]


def decoy_separated() -> bool:
    pid = subprocess.run(["/usr/bin/systemctl", "show", "-p", "MainPID", "--value", "azazel-lure-decoy"],
                         capture_output=True, text=True, timeout=5).stdout.strip()
    if not pid or pid == "0":
        return False
    return os.readlink(f"/proc/{pid}/ns/net") != os.readlink("/proc/1/ns/net")


def reachable(addr: str, port: int, banner: bool = False) -> bool:
    try:
        with socket.create_connection((addr, port), timeout=3) as s:
            if banner:
                s.settimeout(3)
                s.sendall(b"PROXY TCP4 127.0.0.1 127.0.0.1 1 22\r\n")
                return s.recv(8).startswith(b"SSH-")
            return True
    except OSError:
        return False


def main() -> int:
    try:
        iface, ip = wan()
    except (OSError, ValueError, IndexError):
        iface = ip = None
    ok = bool(ip) and decoy_separated() and all(reachable(ip, p) for p in PORTS) and reachable(*DECOY, banner=True)
    if not ok:
        try:
            os.unlink(OUT)
        except FileNotFoundError:
            pass
        print("decoy-evidence: separation not shown; evidence withdrawn", file=sys.stderr)
        return 1
    now = time.time()
    boot_id = open("/proc/sys/kernel/random/boot_id", encoding="ascii").read().strip()
    record = {
        "schema": "azazel-edge/decoy-separation/v1", "boot_id": boot_id, "observed_epoch": now,
        "separation": "network_namespace", "decoy_ports": list(PORTS), "ingress_interface": iface,
        "ingress_path_check": {"result": "reachable", "checked_epoch": now, "via_interface": iface,
                               "decoy_ports": list(PORTS)},
    }
    os.makedirs(os.path.dirname(OUT), mode=0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(OUT))
    with os.fdopen(fd, "w") as f:
        json.dump(record, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
