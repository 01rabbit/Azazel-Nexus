"""Offline Linux guest. Accept only a pinned read-only VirtIO store clone."""
from pathlib import Path
import fcntl
import hashlib
import os
import re
import stat
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replica_lab import import_copy
from offline_replica import receipt
from vault_stream import require


def virtio(path, root):
    require(re.fullmatch(r"/dev/vd[a-z]+", path))
    require(root.resolve(strict=True).name == Path(path).name)
    require((root / "device/driver").resolve(strict=True).name == "virtio_blk")


def guard(fp, path, length):
    info = os.fstat(fp.fileno())
    require(stat.S_ISBLK(info.st_mode))
    dev = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
    root = Path("/sys/dev/block") / dev
    seq = (root / "diskseq").read_text().strip()
    require(seq.isdecimal() and int(seq) > 0)

    def check():
        virtio(path, root)
        node = os.lstat(path)
        require(os.path.samestat(info, node) and node.st_rdev == info.st_rdev)
        require((root / "diskseq").read_text().strip() == seq)
        require((root / "ro").read_text().strip() == "1")
        require(int((root / "size").read_text()) * 512 == length)
        require(not (root / "partition").exists() and not any(root.glob("*/partition")))
        require(not any((root / "holders").iterdir()))
        require(all(line.split()[2] != dev for line in Path("/proc/self/mountinfo").read_text().splitlines()))
        require(fcntl.fcntl(fp, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
        require(struct.unpack("=i", fcntl.ioctl(fp, 0x125e, bytes(4)))[0] == 1)
        require(struct.unpack("=Q", fcntl.ioctl(fp, 0x80081272, bytes(8)))[0] == length)
    check()
    return check


def match(fp, check, length, pin):
    check()
    fp.seek(0)
    left = length
    digest = hashlib.sha256()
    while left:
        chunk = fp.read(min(4 << 20, left))
        require(chunk)
        digest.update(chunk)
        left -= len(chunk)
        if left % (1024 << 20) == 0:
            check()
    require(not fp.read(1) and digest.hexdigest() == pin)
    check()


def ingest(path, length, pin, doc, raw, raw_hash, generation, limit):
    require(0 < limit <= length and length % 512 == 0)
    require(raw > 0 and raw % 512 == 0)
    require(re.fullmatch("[1-9][0-9]{0,17}", generation))
    for value in (pin, doc, raw_hash):
        require(re.fullmatch("[0-9a-f]{64}", value))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_EXCL), "rb", buffering=0) as fp:
        check = guard(fp, path, length)
        match(fp, check, length, pin)
        import_copy("/usr/sbin/debugfs", path, doc, limit, raw, Path("incoming"), generation,
                    expected_raw_hash=raw_hash, virtual_check=check)
        match(fp, check, length, pin)
        receipt(Path("incoming/unsigned.txt"), doc, generation, raw, raw_hash)
    print("VIRTUAL-RECEIPT-MATCH-PENDING-SIGNATURE")


def main(path, length, pin, doc, raw, raw_hash, generation, limit):
    require(sys.platform == "linux" and sys.flags.isolated and sys.flags.dont_write_bytecode)
    require(re.fullmatch(r"/dev/vd[a-z]+", path) and stat.S_ISBLK(os.lstat(path).st_mode))
    here = Path.cwd().stat()
    require(here.st_uid == os.geteuid() and stat.S_IMODE(here.st_mode) == 0o700)
    require(not os.path.lexists("incoming"))
    os.umask(0o077)
    ingest(path, int(length), pin, doc, int(raw), raw_hash, generation, int(limit))


if __name__ == "__main__":
    main(*sys.argv[1:])
