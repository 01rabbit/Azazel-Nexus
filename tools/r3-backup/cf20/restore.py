"""Quarantined regular-file recovery, never replay a system tree."""
import hashlib
import json
import os
from pathlib import Path
import stat
import tarfile


def check(ok):
    if not ok:
        raise ValueError("recovery evidence rejected")


def digest(f):
    return hashlib.file_digest(f, "sha256").hexdigest()


def plain(path):
    st = path.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)


def restore(root, stage):
    check(stat.S_ISDIR(root.lstat().st_mode))
    check(not any(stage.iterdir()))
    meta = root / "manifest.json"
    plain(meta)
    check(meta.stat().st_size <= 8 << 20)
    doc = json.loads(meta.read_bytes())
    check(doc["candidate"] == "c6594f5df3f328d6ae2ec34f2d2802d9f456b42b")
    groups = ("R", "S", "offline")
    check(set(doc["sha256"]) == set(groups) == set(doc["rows"]))
    for role in groups:
        path = root / (role + ".tar")
        plain(path)
        with path.open("rb") as f:
            check(digest(f) == doc["sha256"][role])
    rows = doc["rows"]["R"]
    check(0 < len(rows) <= 8192)
    names = set()
    files = []
    with tarfile.open(root / "R.tar", mode="r:") as archive:
        for m in archive:
            n = m.name
            p = Path(n)
            check(n in rows and n not in names and str(p) == n and ".." not in p.parts)
            check(len(p.parts) > 1 and p.parts[0] in {"etc", "opt", "usr"})
            check(not p.is_relative_to("etc/azazel/commissioning"))
            names.add(n)
            row = rows[n]
            if m.isdir():
                check(stat.S_ISDIR(row[0]))
            elif m.issym():
                check(stat.S_ISLNK(row[0]) and m.linkname == row[4])
            else:
                check(m.isfile() and stat.S_ISREG(row[0]) and m.size == row[4])
                check(digest(archive.extractfile(m)) == row[5])
                files.append(m)
        check(names == set(rows) and files)
        fs = os.statvfs(stage)
        check(sum(m.size + fs.f_frsize for m in files) + (32 << 20) < fs.f_bavail * fs.f_frsize)
        for m in files:
            # No archive paths, links, devices, ACLs or execution rights recreated.
            dst = stage / hashlib.sha256(m.name.encode()).hexdigest()
            with dst.open("xb") as out, archive.extractfile(m) as src:
                os.fchmod(out.fileno(), 0o600)
                while chunk := src.read(1048576):
                    out.write(chunk)
            with dst.open("rb") as f:
                check(digest(f) == rows[m.name][5])
    print("R regular files verified:", len(files))


if __name__ == "__main__":
    restore(Path("/capture/capture"), Path("/stage"))
