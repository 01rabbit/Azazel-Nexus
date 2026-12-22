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


def approved_pin(raw, signature, public, expected):
    check(hashlib.sha256(public).hexdigest() == expected)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    key = load_pem_public_key(public)
    check(isinstance(key, Ed25519PublicKey) and len(raw) == 32 and len(signature) == 64)
    key.verify(signature, raw)
    return raw


if __name__ == "__main__":
    check(Path.cwd().parent == Path("/mnt") and Path.cwd().name.startswith("r3."))
    primary, replica = Path("vault/disk"), Path("mac/sealed")
    check(len(sys.argv) == 4)
    pin = approved_pin(Path("keys/approved-digest").read_bytes(),
                       Path(sys.argv[3]).read_bytes(), Path(sys.argv[2]).read_bytes(),
                       Path("/run/r3-authority/public.sha256").read_text().strip())
    if sys.argv[1] == "export":
        check(primary.stat().st_size == 4 << 30 and digest(primary) == pin)
        copy(primary, replica, pin)
        print("CLOSED CIPHERTEXT COPY VERIFIED")
    elif sys.argv[1] == "recover":
        check(not Path("synthetic.img").exists() and not primary.exists())
        copy(replica, primary, pin)
        print("REPLACEMENT FROM REPLICA VERIFIED")
    else:
        raise ValueError("mode")
