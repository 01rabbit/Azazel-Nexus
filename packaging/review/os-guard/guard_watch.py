"""OS hold owner. No lease grants. A broken invariant latches the unit failed."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

ROOT = Path("/etc/azazel-os-guard")
TABLES = ("azazel_management_static", "azazel_management_boundary", "azazel_management_mirror")


def role_check(members, roles):
    return (type(roles) is dict and all(type(k) is str and v in ("protected", "wan")
            for k, v in roles.items()) and all(roles.get(k) == "protected" for k in members))


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate role")
    return dict(items)


def configured_roles():
    path = ROOT / "roles.json"
    if not os.path.lexists(path):
        return {}
    st = path.lstat()
    if not path.is_file() or path.is_symlink() or st.st_uid or st.st_mode & 0o022:
        raise ValueError("untrusted inventory")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def topology(roles):
    bridge = Path("/sys/class/net/br0")
    if not bridge.exists():
        return
    if not role_check([entry.name for entry in (bridge / "brif").iterdir()], roles):
        raise ValueError("unverified protected bridge")


def startup_topology(roles, *, required=False):
    # Once observed, a disappearing bridge cannot count as an empty bridge.
    bridge = Path("/sys/class/net/br0")
    if not required:
        try:
            bridge.lstat()
        except FileNotFoundError:
            return False
    deadline = time.monotonic() + 1.0
    while True:
        try:
            members = [entry.name for entry in (bridge / "brif").iterdir()]
        except FileNotFoundError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.05, remaining))
            if time.monotonic() >= deadline:
                raise
            continue
        if not role_check(members, roles):
            raise ValueError("unverified protected bridge")
        return True


# Two bounded calls within TimeoutStartSec=30. Runtime stays at two seconds.
STARTUP_NFT_SECONDS = 8


def nft(*args, data=None, timeout=2):
    return subprocess.run(["/usr/sbin/nft", *args], input=data, check=True,
                          timeout=timeout, stdout=subprocess.PIPE).stdout


def install(*, timeout=2):
    # Commit all three replacements together, including on service restart.
    commands = b""
    for table in TABLES:
        commands += f"add table inet {table}\ndelete table inet {table}\n".encode()
    for name in ("static.nft", "hold.nft"):
        commands += (ROOT / name).read_bytes() + b"\n"
    nft("-f", "-", data=commands, timeout=timeout)


def notify(message):
    address = os.environ["NOTIFY_SOCKET"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(message, "\0" + address[1:] if address.startswith("@") else address)


def main():
    started = time.monotonic()
    phase = "roles"
    try:
        roles = configured_roles()
        phase = "topology"
        observed = startup_topology(roles)
        phase = "install"
        install(timeout=STARTUP_NFT_SECONDS)
        installed = time.monotonic()
        phase = "readback"
        baseline = nft("-s", "-n", "list", "table", "inet", TABLES[0],
                       timeout=STARTUP_NFT_SECONDS)
        if not baseline.strip():
            raise ValueError("empty static guard")
        phase = "final-topology"
        startup_topology(roles, required=observed)
        phase = "notify"
        print(f"WG-B1 verified install_end={installed - started:.3f}s "
              f"total={time.monotonic() - started:.3f}s", file=sys.stderr, flush=True)
        notify(b"READY=1")
    except Exception as exc:
        print(f"WG-B1 phase={phase} error={type(exc).__name__} "
              f"elapsed={time.monotonic() - started:.3f}s", file=sys.stderr, flush=True)
        raise
    while True:
        time.sleep(0.5)
        try:
            topology(roles)
            if nft("-s", "-n", "list", "table", "inet", TABLES[0]) != baseline:
                raise ValueError("static guard drift")
            tables = nft("list", "tables").splitlines()
            if b"table inet azazel_management_static" not in tables:
                raise ValueError("static guard lost")
            if any(f"table inet {t}".encode() not in tables for t in TABLES[1:]):
                # Loss of the replaceable lease tables must not stop local SSH.
                # Only re-arm a closed hold while the static boundary is intact.
                if nft("-s", "-n", "list", "table", "inet", TABLES[0]) != baseline:
                    raise ValueError("static guard lost during lease recovery")
                install()
            notify(b"WATCHDOG=1")
        except Exception:
            install()
            raise


if __name__ == "__main__":
    main()
