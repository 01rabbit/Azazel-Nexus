"""Disposable transfer only. Never parse a user-supplied device or command."""
import hashlib
import os
from pathlib import Path
import shutil
import sys


def check(ok):
    if not ok:
        raise ValueError("replica check")


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").digest()


def copy(src, dst, pin, *, size=4 << 30, free=None):
    check(src.is_file() and not src.is_symlink() and src.stat().st_size == size)
    room = shutil.disk_usage(dst.parent).free if free is None else free
    check(room >= size + (64 << 20) and not os.path.lexists(dst))
    tmp = dst.with_suffix(".partial")
    with tmp.open("xb") as out, src.open("rb") as inp:
        os.posix_fallocate(out.fileno(), 0, size)
        shutil.copyfileobj(inp, out, 1 << 20)
        check(out.tell() == size)
        os.fsync(out)
    check(tmp.stat().st_size == size and digest(tmp) == pin == digest(src))
    os.link(tmp, dst)
    tmp.unlink()
    fd = os.open(dst.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    check(digest(dst) == pin)


if __name__ == "__main__":
    check(Path.cwd().parent == Path("/mnt") and Path.cwd().name.startswith("r3."))
    primary, replica = Path("vault/disk"), Path("mac/sealed")
    pin = Path("keys/approved-digest")
    if sys.argv[1:] == ["export"]:
        check(primary.stat().st_size == 4 << 30 and digest(primary) == pin.read_bytes())
        copy(primary, replica, pin.read_bytes())
        print("CLOSED CIPHERTEXT COPY VERIFIED")
    elif sys.argv[1:] == ["recover"]:
        check(not Path("synthetic.img").exists() and not primary.exists())
        copy(replica, primary, pin.read_bytes())
        print("REPLACEMENT FROM REPLICA VERIFIED")
    else:
        raise ValueError("mode")
