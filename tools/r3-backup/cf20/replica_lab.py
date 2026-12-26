"""Offline review only. Read an unmounted ext4 *regular image* in a private lab.
No discovery, device input, shell expansion, secret key, or mount.
"""
import hashlib
import re
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vault_stream import parse, require, file_hash


def extract(tool, image, item, limit, out, generation):
    # Never ask debugfs to create files. A lookup error may still exit zero.
    env = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    with tempfile.TemporaryFile() as log, subprocess.Popen([tool, "-R", "cat /pending-" + generation + "/" + item, str(image)],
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


def import_copy(tool, image, pin, capacity, raw_size, destination, generation, loop=None, *, expected_raw_hash=None, virtual_check=None):
    require(re.fullmatch("[1-9][0-9]{0,17}", generation))
    binary = Path(tool).resolve(strict=True)
    tool_hash = file_hash(binary)
    require(binary.name == "debugfs")
    version = subprocess.check_output([tool, "-V"], stderr=subprocess.STDOUT,
                                      env={"LC_ALL":"C", "PATH":"/usr/bin:/bin"})
    require(version.startswith(b"debugfs ") and len(version) < 1024)
    import io
    require(Path(tool).is_absolute() and Path(image).is_absolute())
    info = os.lstat(image)
    if virtual_check is not None:
        require(loop is None and stat.S_ISBLK(info.st_mode) and expected_raw_hash is not None)
        virtual_check()
    elif loop:
        # Only the hosted synthetic loop. Recheck backing, bounds, read-only
        # status and mount exclusion before each read and before promotion.
        def validate_loop():
            require(sys.platform == "linux" and re.fullmatch(r"/dev/loop[0-9]+", image))
            require(stat.S_ISBLK(info.st_mode) and os.lstat(image).st_rdev == info.st_rdev)
            dev = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
            root = Path("/sys/dev/block") / dev
            require((root / "ro").read_text().strip() == "1")
            require((root / "loop/backing_file").read_text().strip() == str(Path.cwd()/("combined.img" if loop=="loop" else "independent/pending.ext4")))
            require(int((root / "loop/offset").read_text()) == ((1025 << 20) if loop=="loop" else 0))
            require(int((root / "loop/sizelimit").read_text()) == (capacity if loop=="loop" else 0))
            require(int((root / "size").read_text())*512 == capacity == 256 << 20)
            require(all(row.split()[2] != dev for row in Path("/proc/self/mountinfo").read_text().splitlines()))
        validate_loop()
    else:
        require(stat.S_ISREG(info.st_mode) and info.st_size >= capacity > 0)
    doc = io.BytesIO()
    _, actual = extract(tool, image, "unsigned.txt", 1024, doc, generation)
    require(actual == pin)
    fields = parse(doc.getvalue(), generation)
    _, size, _, digest, closed, _ = fields
    require(size == raw_size and closed <= capacity)
    if expected_raw_hash is not None:
        require(fields[2] == expected_raw_hash)
    destination.mkdir(mode=0o700)
    require(shutil.disk_usage(destination).free >= closed + (64 << 20))
    if virtual_check is not None:
        virtual_check()
    elif loop:
        validate_loop()
    partial = destination / "partial"
    with partial.open("xb") as out:
        require(extract(tool, image, "full.luks", closed, out, generation) == (closed, digest))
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
    if virtual_check is not None:
        virtual_check()
    elif loop:
        validate_loop()
    require(file_hash(binary) == tool_hash)
    with (destination / "reader.txt").open("xb") as record:
        record.write(tool_hash.encode() + b"\n" + version)
    os.link(partial, destination / "full.luks")
    partial.unlink()
    # No activation or acceptance marker. Require separate signed verification.


def fingerprint(path):
    s = os.lstat(path)
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


if __name__ == "__main__":
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    os.umask(0o077)
    tool, image, pin, cap, raw, generation, mode = sys.argv[1:]
    require(mode in ("image", "loop", "sparse"))
    import_copy(tool, image, pin, int(cap), int(raw), Path("incoming"), generation, None if mode=="image" else mode)
