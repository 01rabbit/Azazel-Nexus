"""Offline R3 transfer adapter. Trusted, quiesced source, private Linux mount namespace.

No device operations or live restore. Independent plans and outer digests are
caller inputs. A source inventory is evidence of stability, not authorization.
"""
import hashlib
from media_registry import BoundVolume, CANDIDATE
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile

from multi_root import EDGE, REQUIRED_R, ROOTS, VENV, read_mounts

ROLES = ("R", "S", "offline")
CUT = {"etc/azazel/commissioning", "var/lib/azazel/secrets"}
CAP = 8 << 20
LIMIT = 8192
FLAGS = ["--numeric-owner", "--acls", "--xattrs", "--xattrs-include=*"]
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def boundary(path, fs, access, expected=None):
    check(path.is_absolute() and path.resolve(strict=True) == path
          and path.is_dir() and path != Path("/"), "path")
    mounts = read_mounts()
    check(len(mounts.get(path, ())) == 1 and not any(
        p != path and p.is_relative_to(path) for p in mounts), "nested mount")
    data = json.loads(subprocess.check_output(
        ["findmnt", "--json", "--mountpoint", path, "-o", "FSTYPE,OPTIONS,SOURCE"],
        env=ENV))["filesystems"]
    check(len(data) == 1 and data[0]["fstype"] == fs, "mount")
    opts = set(data[0]["options"].split(","))
    check({access, "nodev", "nosuid", "noexec"} <= opts, "options")
    check(path.stat().st_uid == 0 and not path.stat().st_mode & 0o077, "private")
    if fs == "ext4":
        dev = Path(data[0]["source"]).resolve(strict=True)
        dm = Path("/sys/class/block") / dev.name / "dm/uuid"
        check(dm.read_text().startswith("CRYPT-LUKS2-"), "LUKS2")
        check(type(expected) is BoundVolume and dm.read_text().strip() == expected.volume.mapper, "identity")
        expected.recheck(path)
        slaves = list((dm.parent.parent / "slaves").iterdir())
        check(len(slaves) == 1 and (slaves[0] / "loop/backing_file").exists(), "loop")
        if access == "ro":
            check((slaves[0] / "ro").read_text().strip() == "1", "loop ro")
            check(opts & {"norecovery", "noload"}, "journal")
            check((dm.parent.parent / "ro").read_text().strip() == "1", "mapper")
    else:
        check("noswap" in opts or len(Path("/proc/swaps").read_text().splitlines()) == 1,
              "swap")


def valid(name):
    p = Path(name)
    return (p.parts and not p.is_absolute() and ".." not in p.parts and
            str(p) == name and len(p.parts) <= 128 and
            not any(name == x or name.startswith(x + "/") for x in CUT))


def inventory(root, roots, links, sockets, mounts):
    rows = {}
    found = set()
    def walk(name):
        if name in CUT:
            return
        check(valid(name) and name not in rows and len(rows) < LIMIT, "scope")
        p = root / name
        check(p.parent.resolve(strict=True) == p.parent and p not in mounts, "boundary")
        check(not any(parent in mounts for parent in p.parents if parent != root and parent.is_relative_to(root)), "mount ancestor")
        st = p.lstat()
        mode = st.st_mode
        if name in sockets:
            check(stat.S_ISSOCK(mode), "socket type")
            found.add(name)
            return
        attrs = {k: hashlib.sha256(os.getxattr(p, k, follow_symlinks=False)).hexdigest()
                 for k in os.listxattr(p, follow_symlinks=False)}
        row = [mode, st.st_uid, st.st_gid, attrs]
        rows[name] = row
        if stat.S_ISDIR(mode):
            for child in sorted(os.listdir(p)):
                walk(name + "/" + child)
        elif stat.S_ISREG(mode):
            check(st.st_nlink == 1, "hardlink")
            row.extend([st.st_size, digest(p)])
        else:
            check(stat.S_ISLNK(mode) and links.get(name) == os.readlink(p), "link or special")
            row.append(os.readlink(p))
    for n in roots:
        walk(n)
    check(found == set(sockets) and set(links) ==
          {n for n, r in rows.items() if stat.S_ISLNK(r[0])}, "layout")
    check(rows and len(encode(rows)) <= CAP, "inventory")
    return rows


def archive_check(path, rows):
    seen = set()
    with tarfile.open(path, "r:") as stream:
        for member in stream:
            n = member.name
            check(valid(n) and n in rows and n not in seen, "archive scope")
            seen.add(n)
            mode = rows[n][0]
            check((member.uid, member.gid, member.mode & 0o7777) ==
                  (rows[n][1], rows[n][2], stat.S_IMODE(mode)), "metadata")
            if member.isfile():
                check(stat.S_ISREG(mode) and member.size == rows[n][4], "size")
                check(hashlib.file_digest(stream.extractfile(member), "sha256").hexdigest()
                      == rows[n][5], "content")
            elif member.issym():
                check(stat.S_ISLNK(mode) and member.linkname == rows[n][4], "link")
            else:
                check(member.isdir() and stat.S_ISDIR(mode), "type")
    check(seen == set(rows), "missing")


# Exact, reviewed synthetic leaves only. Never infer permission from discovery.
CONFIG = "etc/azazel"
FILES = {
    CONFIG + "/ui/display.ini": "R",
    CONFIG + "/ui/checkpoint": "S",
    CONFIG + "/test": "S",
}


def split_config(rows):
    """Move only approved regular files. Parent metadata stays in S."""
    source = rows["S"]
    selected = {k: v for k, v in source.items()
                if k == CONFIG or k.startswith(CONFIG + "/")}
    dirs = {str(parent) for k in FILES for parent in Path(k).parents
            if parent.is_relative_to(CONFIG)}
    check(set(selected) == set(FILES) | dirs, "config coverage")
    for name in dirs:
        check(stat.S_ISDIR(selected[name][0]), "config directory")
    for name, role in FILES.items():
        check(valid(name) and stat.S_ISREG(selected[name][0])
              and role in ("R", "S"), "config type")
        if role == "R":
            check(name not in rows["R"], "config collision")
            rows["R"][name] = source.pop(name)
    return rows


def restore_inventory(stage, plan):
    roots, links, sockets = plan["R"]
    rows = inventory(stage, [*roots, CONFIG], links, sockets, read_mounts())
    # GNU tar creates enclosing directories in private tmpfs. These synthetic
    # parents are not authorized restore entries and carry no archived metadata.
    parents = {str(p) for n, role in FILES.items() if role == "R"
               for p in Path(n).parents if p.is_relative_to(CONFIG)}
    for n in parents:
        check(stat.S_ISDIR(rows[n][0]), "stage parent")
        del rows[n]
    return rows


def validate(plan):
    check(set(plan) == set(ROLES), "roles")
    names = []
    for role, (roots, links, sockets) in plan.items():
        check(roots and all(valid(n) for n in roots), "roots")
        for name in roots:
            p = Path(name)
            check(all(not p.is_relative_to(other) and not other.is_relative_to(p)
                      for other in names), "overlap")
            names.append(p)
            if role == "R":
                check(p.parts[0] in {"etc", "usr", "opt"} and len(p.parts) > 1, "runtime")
        check(not sockets or role == "S", "socket role")
        for key in [*links, *sockets]:
            check(valid(key) and any(Path(key).is_relative_to(x) for x in roots), "declaration")
    check(EDGE in plan["R"][0], "old slot")
    for k, expected in dict(ROOTS, offline=("delivery",)).items():
        check(set(plan[k][0]) == set(expected), "role roots")
    return hashlib.sha256(encode([CANDIDATE, plan, FILES])).hexdigest()


def verify_registration(expected, pin, authority):
    check(type(expected) is BoundVolume, "identity")
    expected.verify_plan(pin, authority=authority)


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def capture(source, volume, plan, budget, *, expected, authority):
    boundary(volume, "ext4", "rw", expected)
    check(source.resolve(strict=True) == source and source != Path("/") and
          not volume.is_relative_to(source) and not source.is_relative_to(volume), "source")
    pin = validate(plan)
    check(expected.plan == pin, 'registration plan')
    check(type(budget) is int and 0 < budget <= 3 << 30, "plan")
    verify_registration(expected, pin, authority)
    mounts = read_mounts()
    def snapshot():
        return split_config({k: inventory(source, *plan[k], mounts) for k in ROLES})
    rows = snapshot()
    for item in REQUIRED_R:
        row = rows["R"].get(item)
        check(row and stat.S_ISREG(row[0]) and row[4] > 0, "incomplete runtime")
    check(len(encode(rows)) <= CAP and
          sum(map(len, rows.values())) == len(set().union(*rows.values())), "overlap or cap")
    check(os.statvfs(volume).f_bavail * os.statvfs(volume).f_frsize > budget + CAP, "space")
    out = volume / "capture"
    check(sum(r[4] for group in rows.values() for r in group.values()
              if stat.S_ISREG(r[0])) <= budget, "budget")
    out.mkdir(mode=0o700)
    hashes = {}
    for k in ROLES:
        path = out / (k + ".tar")
        with path.open("xb") as fd:
            subprocess.run(["prlimit", f"--fsize={budget}:{budget}", "--", "tar", *FLAGS, "-C", source, "--no-recursion", "--null",
                            "--verbatim-files-from", "-cf", "-", "-T", "-"],
                           input=b"".join(os.fsencode(n) + b"\0" for n in rows[k]),
                           stdout=fd, env=ENV, check=True, timeout=300)
            os.fsync(fd)
        budget -= path.stat().st_size
        check(budget >= 0, "budget")
        archive_check(path, rows[k])
        hashes[k] = digest(path)
    check(snapshot() == rows and read_mounts() == mounts, "drift")
    sync_directory(out)
    raw = encode(dict(candidate=CANDIDATE, rows=rows, sha256=hashes, plan=pin, volume=expected.volume.mapper))
    check(len(raw) <= CAP, "manifest")
    with (out / "manifest.json").open("xb") as fd:
        fd.write(raw)
        fd.flush()
        os.fsync(fd)
    sync_directory(out)
    sync_directory(volume)
    return hashlib.sha256(raw).hexdigest()


def rehearse(volume, stage, trust, plan, *, expected, authority):
    boundary(volume, "ext4", "ro", expected)
    boundary(stage, "tmpfs", "rw")
    check(not any(stage.iterdir()) and stage.stat().st_mode & 0o077 == 0, "stage")
    verify_registration(expected, validate(plan), authority)
    out = volume / "capture"
    check(out.resolve(strict=True) == out and
          set(os.listdir(out)) == {"manifest.json", *(k + ".tar" for k in ROLES)}, "set")
    for p in out.iterdir():
        check(stat.S_ISREG(p.lstat().st_mode) and p.lstat().st_nlink == 1, "file")
    meta = out / "manifest.json"
    check(meta.stat().st_size <= CAP and digest(meta) == trust, "trust")
    data = json.loads(meta.read_bytes())
    check(data["volume"] == expected.volume.mapper, "identity")
    check(data.get("candidate") == CANDIDATE, "candidate")
    check(validate(plan) == data["plan"] == expected.plan, "changed plan")
    for role in ROLES:
        for n, row in data["rows"][role].items():
            if n in FILES:
                check(FILES[n] == role and stat.S_ISREG(row[0]), "config role")
            elif n == CONFIG or n.startswith(CONFIG + "/"):
                check(role == "S" and stat.S_ISDIR(row[0]), "config scope")
            else:
                check(any(Path(n).is_relative_to(root) for root in plan[role][0]), "role scope")
    check(all(n in data["rows"][r] for n, r in FILES.items()), "missing config")
    for k in ROLES:
        path = out / (k + ".tar")
        check(digest(path) == data["sha256"][k], "digest")
        archive_check(path, data["rows"][k])
    fs = os.statvfs(stage)
    needed = sum((r[4] if stat.S_ISREG(r[0]) else 0) + fs.f_frsize
                 for r in data["rows"]["R"].values())
    check(fs.f_bavail * fs.f_frsize > needed and
          fs.f_favail > len(data["rows"]["R"]), "stage space")
    subprocess.run(["tar", *FLAGS, "--same-owner", "--same-permissions",
                    "--delay-directory-restore", "-C", stage, "-xf", out / "R.tar"],
                   check=True, env=ENV, timeout=300)
    check(restore_inventory(stage, plan) == data["rows"]["R"], "restore")
