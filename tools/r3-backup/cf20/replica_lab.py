"""Offline review only. Read an unmounted ext4 *regular image* in a private lab.
No discovery, device input, shell expansion, secret key, or mount.
"""
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vault_stream import parse, require, file_hash


def extract(tool, image, item, limit, out):
    # Never ask debugfs to create files. A lookup error may still exit zero.
    env = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    with tempfile.TemporaryFile() as log, subprocess.Popen([tool, "-R", "cat /pending-1/" + item, str(image)],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=log, env=env) as child:
        try:
            digest = hashlib.sha256()
            count = 0
            while True:
                buf = child.stdout.read(min(1 << 20, limit + 1 - count))
                if not buf:
                    break
                count += len(buf)
                require(count <= limit)
                digest.update(buf)
                require(out.write(buf) == len(buf))
            require(child.wait(timeout=10) == 0)
            require(log.tell() <= 4096)
            log.seek(0)
            messages = log.read().splitlines()
            require(len(messages) == 1 and messages[0].startswith(b"debugfs "))
            return count, digest.hexdigest()
        finally:
            if child.poll() is None:
                child.kill()


def import_copy(tool, image, pin, capacity, raw_size, destination):
    # First capture only. Pins and limits must be supplied out of band.
    import io
    require(Path(tool).is_absolute() and Path(image).is_absolute())
    info = os.lstat(image)
    require(stat.S_ISREG(info.st_mode) and info.st_size >= capacity > 0)
    doc = io.BytesIO()
    _, actual = extract(tool, image, "unsigned.txt", 1024, doc)
    require(actual == pin)
    fields = parse(doc.getvalue(), "1")
    _, size, _, digest, closed, _ = fields
    require(size == raw_size and closed <= capacity)
    destination.mkdir(mode=0o700)
    require(shutil.disk_usage(destination).free >= closed + (64 << 20))
    partial = destination / "partial"
    with partial.open("xb") as out:
        require(extract(tool, image, "full.luks", closed, out) == (closed, digest))
        out.flush()
        os.fsync(out.fileno())
    require((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            == fingerprint(image))
    require(file_hash(partial) == digest)
    with partial.open("rb") as f:
        require(f.read(8) == b"LUKS\xba\xbe\x00\x02")
    with (destination / "unsigned.txt").open("xb") as out:
        require(out.write(doc.getvalue()) == len(doc.getvalue()))
        out.flush()
        os.fsync(out.fileno())
    require(file_hash(destination / "unsigned.txt") == pin)
    os.link(partial, destination / "full.luks")
    partial.unlink()
    # No activation or acceptance marker. Require separate signed verification.


def fingerprint(path):
    s = os.lstat(path)
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


if __name__ == "__main__":
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    os.umask(0o077)
    tool, image, pin, cap, raw = sys.argv[1:]
    import_copy(tool, image, pin, int(cap), int(raw), Path("incoming"))
