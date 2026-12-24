"""Sparse replica rehearsal. Never skip a read. No device opens or activation."""
import hashlib
import os
from pathlib import Path
import shutil
import stat
import sys
from tempfile import TemporaryDirectory

STEP = 1 << 20


def require(ok):
    if not ok:
        raise ValueError("replica quarantined")


def digest(fp):
    h = hashlib.sha256()
    while True:
        block = fp.read(STEP)
        if not block:
            return h.hexdigest()
        h.update(block)


def probe(dest, reserve):
    require(shutil.disk_usage(dest).free >= reserve + 8 * STEP)
    with (dest / "sparse.test").open("xb") as f:
        f.seek(8 * STEP - 1)
        f.write(b"x")
        f.flush()
        os.fsync(f.fileno())
        require(os.fstat(f.fileno()).st_blocks * 512 < STEP)


def extent(f):
    import uuid
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from direct_media import plan, tables, START
    size = snapshot(f)[2]
    end = plan(size, 512)
    # Use the separately retained pre-capture inventory, never the source GPT.
    record = Path("verified.txt").read_text().splitlines()
    ids = [uuid.UUID(x) for x in record[1].split()]
    require(len(set(ids)) == len(ids) == 3 and all(x.int for x in ids))
    front, tail = tables(size, end, ids)
    f.seek(0)
    require(f.read(len(front)) == front)
    f.seek(end)
    require(f.read(len(tail)) == tail)
    f.seek(START + 1024 + 104)
    require(f.read(16) == uuid.UUID(record[3]).bytes)
    return START, end - START


def snapshot(fp):
    s = os.fstat(fp.fileno())
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def sparse(source, dest, offset, length, budget, reserve, live, pin):
    before = snapshot(source)
    require(stat.S_ISREG(os.fstat(source.fileno()).st_mode))
    require(0 <= offset and 0 < length <= before[2] - offset)
    require(offset % 512 == length % 512 == 0 and budget > 0 and reserve > 0)
    dest.mkdir(mode=0o700)
    probe(dest, reserve)
    target = dest / "pending.ext4"
    source.seek(offset)
    left, spent = length, 0
    h = hashlib.sha256()
    zero = bytes(STEP)
    with target.open("xb", buffering=0) as out:
        while left:
            require(live() is True)
            n = min(STEP, left)
            data = source.read(n)
            require(len(data) == n and live() is True)
            h.update(data)
            left -= n
            if data == zero[:n]:
                out.seek(n, os.SEEK_CUR)
                continue
            spent += n
            require(spent <= budget and shutil.disk_usage(dest).free >= reserve + n)
            require(out.write(data) == n)
        out.truncate(length)
        os.fsync(out.fileno())
    s = target.stat()
    require(s.st_size == length and s.st_blocks * 512 <= budget)
    require(shutil.disk_usage(dest).free >= reserve)
    require(snapshot(source) == before and h.hexdigest() == pin)
    with target.open("rb", buffering=0) as check:
        if sys.platform == "darwin":
            import fcntl
            require(fcntl.fcntl(check.fileno(), 48, 1) == 0)
        require(digest(check) == pin)
    require(live() is True and snapshot(source) == before)
    # A verified container still needs independent signed payload verification.
    return target


def trial():
    with TemporaryDirectory() as td:
        root = Path(td)
        image = root / "backing"
        length = STEP * 32 + 512
        with image.open("xb") as f:
            f.seek(STEP)
            f.write(b"x")
            f.truncate(length)
        with image.open("rb") as f:
            pin = digest(f)
            live = lambda: True
            seq = iter([True, False])
            for i, (limit, margin, ok, expected) in enumerate([
                    (512, STEP, live, pin), (STEP, 1 << 62, live, pin),
                    (STEP, STEP, lambda: next(seq), pin), (STEP, STEP, live, "0"*64)]):
                try:
                    sparse(f, root/str(i), 0, length, limit, margin, ok, expected)
                except ValueError:
                    continue
                raise RuntimeError("negative test accepted")
            p = sparse(f, root/"ok", 0, length, 2*STEP, STEP, live, pin)
            require(p.stat().st_blocks * 512 < length // 4)
            try:
                sparse(f, root/"ok", 0, length, 2*STEP, STEP, live, pin)
            except FileExistsError:
                pass
            else:
                raise RuntimeError("destination reused")
    print("SPARSE-REPLICA-PASS")


if __name__ == "__main__":
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    os.umask(0o077)
    if sys.argv[1:] == ["trial"]:
        trial()
    elif sys.argv[1:] == ["capture"]:
        with open("combined.img", "rb") as f:
            offset, size = extent(f)
            f.seek(offset)
            h = hashlib.sha256()
            for _ in range(size // STEP):
                h.update(f.read(STEP))
            sparse(f, Path("independent"), offset, size, size//2,
                   64*STEP, lambda: True, h.hexdigest())
            require(extent(f) == (offset, size))
    else:
        raise ValueError("unknown rehearsal")
