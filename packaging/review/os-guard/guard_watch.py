"""OS hold owner. No lease grants. A broken invariant latches the unit failed."""
import json
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

ROOT = Path("/etc/azazel-os-guard")
TABLES = ("azazel_management_static", "azazel_management_boundary", "azazel_management_mirror")


import re
import stat

def role_check(members, roles):
    return (type(roles) is dict and all(type(k) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,14}", k)
            and k not in ("lo", "br0") and v in ("protected", "wan")
            for k, v in roles.items()) and all(roles.get(k) == "protected" for k in members))


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate role")
    return dict(items)


def configured_roles():
    path = ROOT / "roles.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink != 1 or st.st_mode & 0o022:
            raise ValueError("untrusted inventory")
        data = stream.read(65537)
        if len(data) > 65536:
            raise ValueError("oversized inventory")
        roles = json.loads(data, object_pairs_hook=unique)
        if not role_check((), roles):
            raise ValueError("invalid inventory")
        return roles


def topology(roles, *, required=False):
    # Runtime must not inherit the cold-start grace period.
    bridge = Path("/sys/class/net/br0")
    if not required:
        try:
            bridge.lstat()
        except FileNotFoundError:
            return False
    if not role_check([entry.name for entry in (bridge / "brif").iterdir()], roles):
        raise ValueError("unverified protected bridge")
    return True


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


# One commit and one batched read within TimeoutStartSec=30.
STARTUP_NFT_SECONDS = 8


def nft(*args, data=None, timeout=2):
    return subprocess.run(["/usr/sbin/nft", *args], input=data, check=True,
                          timeout=timeout, stdout=subprocess.PIPE).stdout


def admission(roles):
    import re
    if not role_check([], roles) or any(not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}', k) or k in ('lo','br0') for k in roles):
        raise ValueError('invalid inventory')
    lines = ['add table bridge azazel_admission', 'delete table bridge azazel_admission',
             'table bridge azazel_admission {','chain ingress {',
             'type filter hook prerouting priority -310; policy accept;']
    for k in sorted(roles):
        if roles[k] == 'protected':
            lines.append(f'meta ibrname "br0" iifname "{k}" accept')
    lines.extend(['meta ibrname "br0" counter drop','}','}'])
    return ('\n'.join(lines)+'\n').encode('ascii')


PINS = {'static.nft': 'a83c7f45a661f9a72a4ebf241157965690a8011eda1324b4e6e5a3e006d88209',
        'hold.nft': 'c1f99687c9833923924e9de27fda4e5e3cab7bd3fe03a65db9ba722e03dc91c7'}


def pinned(name):
    fd = os.open(ROOT / name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o022:
            raise ValueError('unsafe guard template')
        data = stream.read(65537)
    if hashlib.sha256(data).hexdigest() != PINS[name]:
        raise ValueError('unexpected guard source')
    return data


def lines(data):
    return [s.strip() for s in data.decode('ascii').splitlines() if s.strip()]


def verify(roles, *, timeout=2, full=True):
    # Independently pinned order.
    names = ['bridge azazel_admission', 'inet '+TABLES[0]]
    expected = lines(admission(roles))[2:]
    if full:
        names.extend('inet '+name for name in TABLES[1:])
    for source in (PINS if full else ['static.nft']):
        expected.extend(s for s in lines(pinned(source)) if not s.startswith(('#', 'create ')))
    # Exact numeric renderings of the pinned rules. tcp dport already implies TCP.
    numeric = {
        'meta l4proto tcp ct direction reply ct state established return':
            'meta l4proto 6 ct direction 1 ct state 0x2 return',
        'meta l4proto tcp counter drop': 'meta l4proto 6 counter drop',
        'meta l4proto tcp ct direction original ct state { new, established } ct status dnat ct original proto-dst { 80, 8080 } tcp dport 18080 return':
            'ct direction 0 ct state { 0x2, 0x8 } ct status 0x20 ct original proto-dst { 80, 8080 } tcp dport 18080 return',
    }
    # One stateless dump, no -f input. Do not log unrelated tables. Require
    # complete top-level blocks and preserve all internal rule ordering.
    dump = nft('-s', '--numeric-priority', '-n', 'list', 'ruleset', timeout=timeout)
    blocks = {}
    current = None
    for row in dump.splitlines():
        if not row.strip():
            continue
        if current is None:
            if not row.startswith(b'table ') or not row.endswith(b' {') or row in blocks:
                raise ValueError('unexpected ruleset header')
            current = row
            blocks[current] = [row]
        else:
            if not row.startswith((b' ', b'\t')) and row != b'}':
                raise ValueError('unexpected ruleset body')
            blocks[current].append(row)
            if row == b'}':
                current = None
    if current is not None:
        raise ValueError('incomplete dump')
    actual = []
    for name in names:
        block = blocks.get(('table '+name+' {').encode('ascii'))
        if not block:
            raise ValueError('missing guard')
        actual.extend(lines(b'\n'.join(block)))
    if actual != [numeric.get(s,s) for s in expected]:
        raise ValueError('guard mismatch')
    if not full:
        # Compare both lease tables in this same snapshot. Only Edge authorizes leases.
        pinned('hold.nft')
        pair = [blocks.get(('table inet '+t+' {').encode()) for t in TABLES[1:]]
        for block in pair:
            if block and not any(row.strip() == b'chain local_tcp {' for row in block):
                raise ValueError('missing lease chain')
        if not all(pair):
            return False
        if pair[0][1:] != pair[1][1:]:
            raise ValueError('asymmetric guard policies')
    return True


def install(roles, *, timeout=2):
    # Commit all four replacements together, including on service restart.
    commands = admission(roles)
    for table in TABLES:
        commands += f"add table inet {table}\ndelete table inet {table}\n".encode()
    for name in ("static.nft", "hold.nft"):
        commands += pinned(name) + b"\n"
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
        if not role_check([], roles) or 'protected' not in roles.values():
            raise ValueError('missing protected inventory')
        phase = "topology"
        observed = startup_topology(roles)
        phase = "install"
        install(roles, timeout=STARTUP_NFT_SECONDS)
        installed = time.monotonic()
        phase = "readback"
        verify(roles, timeout=STARTUP_NFT_SECONDS)
        phase = "final-topology"
        observed = startup_topology(roles, required=observed)
        if configured_roles() != roles:
            raise ValueError('inventory changed')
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
            observed = topology(roles, required=observed)
            if configured_roles() != roles:
                raise ValueError('admission drift')
            if not verify(roles, full=False):
                # Restore closed hold only for persistent loss with a verified static boundary.
                if not verify(roles, full=False):
                    if configured_roles() != roles:
                        raise ValueError('inventory changed')
                    install(roles)
                    verify(roles)
            observed = topology(roles, required=observed)
            if configured_roles() != roles:
                raise ValueError('inventory changed')
            notify(b"WATCHDOG=1")
        except Exception:
            install({})
            raise


if __name__ == "__main__":
    main()