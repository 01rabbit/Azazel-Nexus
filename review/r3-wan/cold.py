"""Disposable regular-file images only. Never accepts block devices."""
import hashlib
import os
from pathlib import Path
import stat
import sys


def checksum(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def copy_checked(source, dest, pin, *, interrupt=False):
    st = source.lstat()
    if not (source.resolve(strict=True) == source and stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1 and not st.st_mode & 0o222 and st.st_size > 0
            and dest.parent.resolve(strict=True) == dest.parent
            and source != dest and not os.path.lexists(dest)):
        raise ValueError("identity")
    if checksum(source) != pin:
        raise ValueError("source")
    tmp = dest.with_suffix(".partial")
    with source.open("rb") as src, tmp.open("xb") as out:
        if not os.path.samestat(st, os.fstat(src.fileno())):
            raise ValueError("changed")
        while block := src.read(4 << 20):
            out.write(block)
            if interrupt:
                raise InterruptedError
        os.fchmod(out.fileno(), 0o400)
        out.flush()
        os.fsync(out.fileno())
    if tmp.stat().st_size != st.st_size or checksum(tmp) != pin or checksum(source) != pin:
        raise ValueError("readback")
    os.link(tmp, dest)
    tmp.unlink()
    directory = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


if __name__ == "__main__":
    work = Path(sys.argv[1])
    if not (work.name.startswith("guard.") and os.environ.get("GITHUB_ACTIONS") == "true"):
        raise RuntimeError("fixture only")
    source = work / "normal.img"
    pin = checksum(source)
    cold, trial = work / "cold.img", work / "trial.img"
    copy_checked(source, cold, pin)
    copy_checked(cold, trial, pin)
    if checksum(trial) != pin:
        raise RuntimeError("trial mismatch")
    print("COLD-COPY-AND-RECOVERY-READBACK-PASS")
