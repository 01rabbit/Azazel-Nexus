"""OS hold owner. No lease grants. A broken invariant latches the unit failed."""
import json
import os
from pathlib import Path
import socket
import subprocess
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


def nft(*args, data=None):
    return subprocess.run(["/usr/sbin/nft", *args], input=data, check=True,
                          timeout=2, stdout=subprocess.PIPE).stdout


def install():
    # Commit all three replacements together, including on service restart.
    commands = b""
    for table in TABLES:
        commands += f"add table inet {table}\ndelete table inet {table}\n".encode()
    for name in ("static.nft", "hold.nft"):
        commands += (ROOT / name).read_bytes() + b"\n"
    nft("-f", "-", data=commands)


def notify(message):
    address = os.environ["NOTIFY_SOCKET"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(message, "\0" + address[1:] if address.startswith("@") else address)


def main():
    roles = configured_roles()
    topology(roles)
    install()
    baseline = nft("-s", "-n", "list", "table", "inet", TABLES[0])
    notify(b"READY=1")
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
