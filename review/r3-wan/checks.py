"""Synthetic guest only. Never authorize or activate a live service."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

HOLD = "azazel-os-hold.service"
ROLES = Path("etc/azazel-os-guard/roles.json")
TREES = ("etc/systemd/system", "run/systemd/system", "usr/lib/systemd/system",
         "etc/systemd/system.control", "run/systemd/system.control",
         "usr/lib/systemd/system.control", "usr/local/lib/systemd/system",
         "run/systemd/transient", "run/systemd/generator", "run/systemd/generator.early",
         "run/systemd/generator.late")


def check(value, reason):
    if not value:
        raise ValueError(reason)


def safe(root, rel):
    p = root / rel
    check(p.parent.resolve() == p.parent, "parent alias")
    s = p.lstat()
    check(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == s.st_gid == 0
          and not stat.S_IMODE(s.st_mode) & ~0o644 and s.st_size <= 65536, "metadata")
    return p.read_bytes()


def overrides(root, units, approved):
    names = set(units) | {HOLD, "ssh.socket", "nftables.service", "azazel-edge-enforce.service"}
    vendor = "usr/lib/systemd/system"
    names.add("sshd.service")
    for tree in TREES:
        folder = root / tree
        if os.path.lexists(folder):
            check(folder.resolve(strict=True) == folder and folder.is_dir(), "unit tree")
    for name in tuple(names):
        f = root / vendor / name
        if f.is_file() and not f.is_symlink():
            for line in safe(root, f.relative_to(root)).decode().splitlines():
                if line.strip().startswith("Alias="):
                    for alias in line.strip().split("=", 1)[1].split():
                        check("/" not in alias and "." in alias, "alias syntax")
                        names.add(alias)
    # Resolve alias chains by name only. Never follow an image link into the host.
    edges = {}
    for tree in TREES:
        for f in (root / tree).glob("*"):
            if f.is_symlink() and f.name.endswith((".socket", ".service")):
                edges.setdefault(Path(os.readlink(f)).name, set()).add(f.name)
    pending = list(names)
    while pending:
        target = pending.pop()
        for alias in edges.get(target, ()):
            if alias not in names:
                names.add(alias)
                pending.append(alias)
    for tree in TREES:
        if tree == vendor:
            continue
        for name in names:
            rel = Path(tree) / name
            f = root / rel
            if not os.path.lexists(f) or rel in approved:
                continue
            if rel == Path("etc/systemd/system/azazel-edge-enforce.service"):
                check(f.is_symlink() and os.readlink(f) == "/dev/null", "old enforce")
            elif name == "sshd.service" and f.is_symlink():
                check(os.readlink(f) == "/usr/lib/systemd/system/ssh.service", "ssh alias")
            else:
                check(False, "unexpected fragment " + str(rel))
    dirs = {"service.d", "socket.d"}
    for name in names:
        dirs.add(name + ".d")
        stem, ext = name.rsplit(".", 1)
        while "-" in stem:
            stem = stem.rsplit("-", 1)[0]
            dirs.add(stem + "-." + ext + ".d")
    for tree in TREES:
        for d in dirs:
            p = root / tree / d
            if not os.path.lexists(p):
                continue
            check(p.resolve(strict=True) == p and p.is_dir(), "drop-in alias")
            for f in p.iterdir():
                if f.name.endswith(".conf"):
                    rel = f.relative_to(root)
                    check(rel in approved and safe(root, rel) == approved[rel],
                          "unexpected drop-in " + str(rel))


def roles(root, approved_digest, members):
    raw = safe(root, ROLES)
    check(stat.S_IMODE((root / ROLES).lstat().st_mode) == 0o644, "service readability")
    check(hashlib.sha256(raw).hexdigest() == approved_digest, "role digest")
    def unique(pairs):
        check(len(pairs) == len(dict(pairs)), "duplicate")
        return dict(pairs)
    data = json.loads(raw, object_pairs_hook=unique)
    check(type(data) is dict and data and all(k and v in ("protected", "wan")
          for k, v in data.items()), "roles")
    check(members and set(members) == {k for k, v in data.items() if v == "protected"},
          "bridge members")


def dependencies(after, binds, listen, bound):
    check(HOLD in after.split() and HOLD in binds.split(), "hold dependency")
    check(bound == "br0" and listen in ("*:22 (Stream)", "[::]:22 (Stream)", "0.0.0.0:22 (Stream)",
          "[::]%br0:22 (Stream)", "0.0.0.0%br0:22 (Stream)"), "ssh socket")


def live():
    def prop(unit, name):
        return subprocess.check_output(["systemctl", "show", unit, "-p", name,
                                        "--value"], text=True, timeout=5).strip()
    unit = "ssh.socket"
    print("synthetic socket", repr(prop(unit,"Listen")), repr(prop(unit,"BindToDevice")), flush=True)
    dependencies(prop(unit, "After"), prop(unit, "BindsTo"), prop(unit, "Listen"),
                 prop(unit, "BindToDevice"))
    check(HOLD in prop("ssh.service", "After").split() and
          HOLD in prop("ssh.service", "BindsTo").split(), "ssh service dependency")
    for name in ("ssh.service", "ssh.socket", "nftables.service", HOLD):
        expected = ("/etc" if name == HOLD else "/usr/lib") + "/systemd/system/" + name
        check(prop(name, "FragmentPath") == expected, "effective fragment " + name)
        allowed = [] if name == HOLD else ["/etc/systemd/system/" + name + ".d/90-azazel-guard.conf"]
        check(prop(name, "DropInPaths").split() == allowed, "effective override")
    print("SSH-EFFECTIVE-DEPENDENCIES-PASS")

if __name__ == "__main__":
    import sys
    if sys.argv[1] == "members":
        roles(Path("/"), sys.argv[2], os.listdir("/sys/class/net/br0/brif"))
        print("BRIDGE-ROLE-PASS")
    else:
        live()
