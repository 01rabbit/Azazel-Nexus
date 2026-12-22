"""Fingerprint sparse lab images, including the position and size of holes."""
import errno
import hashlib
import os
import stat
import struct
import sys
from pathlib import Path


def fingerprint(path):
    h = hashlib.sha256(b"cf20-sparse-v1\0")
    with path.open("rb", buffering=0) as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("regular lab files only")
        size = before.st_size
        h.update(struct.pack(">Q", size))
        pos = 0
        while pos < size:
            try:
                start = f.seek(pos, os.SEEK_DATA)
            except OSError as exc:
                if exc.errno != errno.ENXIO:
                    raise
                break
            end = f.seek(start, os.SEEK_HOLE)
            if not pos <= start < end <= size:
                raise ValueError("invalid extent")
            h.update(struct.pack(">QQ", start, end))
            f.seek(start)
            remaining = end - start
            while remaining:
                chunk = f.read(min(remaining, 1 << 20))
                if not chunk:
                    raise EOFError
                h.update(chunk)
                remaining -= len(chunk)
            pos = end
        after = os.fstat(f.fileno())
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
                size, before.st_mtime_ns, before.st_ctime_ns):
            raise ValueError("concurrent change")
    return h.hexdigest()


def control():
    path = Path("sparse-control")
    with path.open("xb") as f:
        f.write(b"A")
        f.truncate(16 << 20)
    original = path.stat()
    prior = fingerprint(path)
    for offset in (0, 8 << 20, original.st_size - 1):
        with path.open("r+b") as f:
            f.seek(offset)
            f.write(b"B")
        os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
        current = fingerprint(path)
        if current == prior or path.stat().st_size != original.st_size:
            raise ValueError("undetected mutation")
        prior = current
    print("CF20-SPARSE-CONTROL-PASS")


if __name__ == "__main__":
    if sys.argv[1:] == ["control"]:
        control()
    else:
        for name in ("usb.img", "source.img"):
            print(name, fingerprint(Path(name)))
