"""Private runner-only SFTP protocol round trip. No listener, no network."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def require(ok):
    if not ok:
        raise ValueError("replica mismatch")


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.digest()


def accept(tmp, final, length, pin):
    require(tmp.is_file() and not tmp.is_symlink() and tmp.stat().st_nlink == 1)
    require(tmp.stat().st_size == length and sha(tmp) == pin)
    with tmp.open("rb+") as f:
        os.fsync(f.fileno())
    os.link(tmp, final)
    tmp.unlink()
    require(sha(final) == pin)


def test(root, server):
    def tx(cmd):
        subprocess.run(["sftp", "-D", server, "-b", "-"], input=cmd+"\n",
                       text=True, check=True, cwd=root, timeout=120)
    original = root / "sealed"
    with original.open("xb") as out:
        for _ in range(32):
            out.write(os.urandom(1 << 20))
    pin, size = sha(original), original.stat().st_size
    require(shutil.disk_usage(root).free > 3*size)
    box = root / "mac"
    box.mkdir(mode=0o700)
    tx("put sealed mac/copy.partial")
    accept(box / "copy.partial", box / "copy", size, pin)
    original.unlink()
    tx("get mac/copy returned.partial")
    accept(root / "returned.partial", root / "returned", size, pin)
    for case in ("truncate", "flip", "collision"):
        tx("get mac/copy suspect")
        bad = root / "suspect"
        with bad.open("rb+") as f:
            if case == "truncate":
                f.truncate(size-1)
            elif case == "flip":
                b = f.read(1)
                f.seek(0)
                f.write(bytes([b[0] ^ 1]))
        try:
            accept(bad, root / ("returned" if case == "collision" else "unexpected"), size, pin)
        except (ValueError, FileExistsError):
            require(not (root / "unexpected").exists() and sha(root / "returned") == pin)
            bad.unlink()
        else:
            raise RuntimeError(case)
    print("SFTP round trip, damaged, short and existing destination: PASS")


if __name__ == "__main__":
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    os.umask(0o077)
    server = next(x for x in ("/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server")
                  if os.path.isfile(x))
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp), server)
