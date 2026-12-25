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
    # APFS may fully allocate small sparse files. Probe above that boundary.
    require(shutil.disk_usage(dest).free >= reserve + 64 * STEP)
    with (dest / "sparse.test").open("xb") as f:
        f.truncate(64 * STEP)
        f.seek(STEP)
        f.write(b"x")
        f.flush()
        os.fsync(f.fileno())
        allocated = os.fstat(f.fileno()).st_blocks * 512
        if allocated >= 2 * STEP:
            raise ValueError("sparse allocation probe failed: %d" % allocated)


def extent(f, inventory=None, size=None):
    import uuid
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from direct_media import plan, tables, START
    if size is None:
        size = snapshot(f)[2]
    end = plan(size, 512)
    # Use the separately retained pre-capture inventory, never the source GPT.
    if inventory is None:
        inventory = Path("verified.txt").read_bytes()
    record = inventory.decode("ascii").splitlines()
    ids = [uuid.UUID(x) for x in record[1].split()]
    require(len(set(ids)) == len(ids) == 3 and all(x.int for x in ids))
    front, tail = tables(size, end, ids)
    f.seek(0)
    require(f.read(len(front)) == front)
    f.seek(end)
    require(f.read(len(tail)) == tail)
    f.seek(START + 1024)
    superblock = f.read(1024)
    require(len(superblock) == 1024 and superblock[56:58] == b"\x53\xef")
    require(superblock[104:120] == uuid.UUID(record[3]).bytes)
    return START, end - START


def snapshot(fp):
    s = os.fstat(fp.fileno())
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def sparse(source, dest, offset, length, budget, reserve, live, pin):
    before = snapshot(source)
    require(stat.S_ISREG(os.fstat(source.fileno()).st_mode))
    require(0 <= offset and 0 < length <= before[2] - offset)
    def current():
        return live() is True and snapshot(source) == before
    return _copy(source, dest, offset, length, budget, reserve, current, pin)


def from_descriptor(source, binding, observe, inventory, inventory_hash, dest, budget, reserve):
    """No CLI. Caller supplies authenticated, separately retained inventory.
    Result establishes transfer integrity only, never payload authenticity.
    """
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from direct_mac import bind
    require(type(inventory) is bytes and len(inventory) <= 2048)
    require(hashlib.sha256(inventory).hexdigest() == inventory_hash)
    live = bind(source, binding, observe, False)
    require(live())
    offset, length = extent(source, inventory, binding.length)
    require(live())
    require(length % STEP == 0)
    source.seek(offset)
    h = hashlib.sha256()
    minimum = 0
    zero = bytes(STEP)
    for _ in range(length // STEP):
        require(live())
        data = source.read(STEP)
        require(len(data) == STEP and live())
        h.update(data)
        if data != zero:
            minimum += STEP
            require(minimum <= budget)
    require(shutil.disk_usage(dest.parent).free >= reserve + minimum + 64*STEP)
    out = _copy(source, dest, offset, length, budget, reserve, live, h.hexdigest())
    require(live() and extent(source, inventory, binding.length) == (offset, length) and live())
    return out, h.hexdigest()


def _copy(source, dest, offset, length, budget, reserve, live, pin):
    require(offset % 512 == length % 512 == 0 and budget > 0 and reserve > 0)
    dest.mkdir(mode=0o700)
    probe(dest, reserve)
    target = dest / "pending.ext4"
    source.seek(offset)
    left, spent = length, 0
    h = hashlib.sha256()
    zero = bytes(STEP)
    with target.open("xb", buffering=0) as out:
        out.truncate(length)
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
            require(os.fstat(out.fileno()).st_blocks * 512 <= budget)
            require(shutil.disk_usage(dest).free >= reserve)
        os.fsync(out.fileno())
    s = target.stat()
    require(s.st_size == length and s.st_blocks * 512 <= budget)
    require(shutil.disk_usage(dest).free >= reserve)
    require(live() is True and h.hexdigest() == pin)
    with target.open("rb", buffering=0) as check:
        if sys.platform == "darwin":
            import fcntl
            require(fcntl.fcntl(check.fileno(), 48, 1) == 0)
        require(digest(check) == pin)
    require(live() is True)
    # A verified container still needs independent signed payload verification.
    return target


def trial_descriptor():
    import uuid
    from types import SimpleNamespace
    from unittest.mock import patch
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from direct_media import tables, plan, START
    import direct_mac
    size = START + 257 * STEP
    binding = SimpleNamespace(length=size)
    ids = [uuid.uuid4() for _ in range(3)]
    store = uuid.uuid4()
    record = ("trial\n" + " ".join(map(str, ids)) + "\ntool\n" + str(store) + "\n").encode()
    pin = hashlib.sha256(record).hexdigest()
    head, tail = tables(size, plan(size, 512), ids)
    with TemporaryDirectory() as td:
        root = Path(td)
        path = root / "test"
        with path.open("xb") as f:
            f.write(head)
            f.seek(START + 1024 + 56)
            f.write(b"\x53\xef")
            f.seek(START + 1024 + 104)
            f.write(store.bytes)
            f.seek(size-len(tail))
            f.write(tail)
        with path.open("rb", buffering=0) as f:
            def simulated(src, target, observe, writable):
                require(src is f and target is binding and writable is False)
                return observe
            with patch.object(direct_mac, "bind", side_effect=simulated):
                def attempt(name, live, token):
                    return from_descriptor(f, binding, live, record, token,
                                           root/name, 4*STEP, STEP)
                for name, live, token in (("wrong", lambda: True, "0"*64),
                                          ("revoked", lambda: False, pin)):
                    try:
                        attempt(name, live, token)
                    except ValueError:
                        continue
                    raise RuntimeError("unsafe input accepted")
                try:
                    from_descriptor(f, binding, lambda: True, record, pin,
                                    root/"too-small", STEP-1, STEP)
                except ValueError:
                    require(not (root/"too-small").exists())
                else:
                    raise RuntimeError("insufficient budget reached copy")
                out, result = attempt("rehearsal", lambda: True, pin)
                require(out.stat().st_size == 256 * STEP and len(result) == 64)
        for address in (512, size-512, START+1024+104):
            with path.open("r+b") as f:
                f.seek(address)
                old = f.read(1)
                f.seek(address)
                f.write(bytes([old[0] ^ 1]))
                try:
                    extent(f, record, size)
                except ValueError:
                    pass
                else:
                    raise RuntimeError("damaged layout accepted")
                f.seek(address)
                f.write(old)
    print("READONLY-HANDOFF-SIMULATION-PASS")


def trial():
    with TemporaryDirectory() as td:
        root = Path(td)
        image = root / "backing"
        length = STEP * 64 + 512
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
        trial_descriptor()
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
