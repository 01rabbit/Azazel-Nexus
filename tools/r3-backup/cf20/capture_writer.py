"""Review library for a trusted offline supervisor. No mount or device provisioning."""
import os
import stat
import hashlib
import re
import secrets
import subprocess
from pathlib import Path

M = 1 << 20


def check(ok):
    if not ok:
        raise ValueError("capture stopped")


def private(st):
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o077


def command(*args, key=None):
    return subprocess.run(args, input=key, check=True, stdout=subprocess.PIPE).stdout


def _scan(source):
    source.seek(0)
    return hashlib.file_digest(source, "sha256").hexdigest()


def _stream(source, limit, output=None):
    source.seek(0)
    h = hashlib.sha256()
    n = 0
    with subprocess.Popen(["zstd", "-q", "-3", "-T1", "-c"],
                          stdin=source, stdout=subprocess.PIPE) as proc:
        with proc.stdout as data:
            while chunk := data.read(M):
                n += len(chunk)
                check(n <= limit)
                h.update(chunk)
                if output is not None:
                    check(output.write(chunk) == len(chunk))
        check(proc.wait() == 0 and n > 0)
    return n, h.hexdigest()


def _put(path, data):
    with open(path, "xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _write(source, raw, generation, key, ceiling, reserve):
    # Private, empty generation directory created by capture(). No retries in place.
    before = _scan(source)
    packed, digest = _stream(source, ceiling)
    size = 16*M + ((packed + M - 1)//M)*M
    space = os.statvfs(".")
    check(size <= ceiling and space.f_bavail * space.f_frsize >= size + reserve)
    vault = "full.luks"
    with open(vault, "xb") as fresh:
        os.posix_fallocate(fresh.fileno(), 0, size)
        os.fsync(fresh.fileno())
        original = os.fstat(fresh.fileno())
    check(original.st_nlink == 1 and stat.S_ISREG(original.st_mode))
    command("cryptsetup", "luksFormat", "--batch-mode", "--type", "luks2",
            "--offset", "32768", "--key-file", "-", vault, key=key)
    name = "r3-" + secrets.token_hex(12)
    device = "/dev/mapper/" + name
    command("cryptsetup", "open", "--type", "luks2", "--key-file", "-", vault, name, key=key)
    try:
        check(int(command("blockdev", "--getsize64", device)) >= packed)
        with open(device, "r+b", buffering=0) as target:
            check(stat.S_ISBLK(os.fstat(target.fileno()).st_mode))
            check(_stream(source, packed, target) == (packed, digest))
            os.fsync(target.fileno())
    finally:
        command("cryptsetup", "close", name)
    check(os.path.samestat(original, os.lstat(vault)))
    check(os.lstat(vault).st_size == size and os.lstat(vault).st_nlink == 1)
    with open(vault, "rb") as f:
        os.fsync(f.fileno())
        closed = hashlib.file_digest(f, "sha256").hexdigest()
    check(_scan(source) == before and source.seek(0, os.SEEK_END) == raw)
    doc = f"r3-full/v1 {generation} zstd-3-T1 {size} {packed} {raw} {before} {closed} {digest}\n"
    _put("unsigned.txt", doc.encode("ascii"))
    # Not committed, trusted or eligible for restoration until independently signed.
    _put("AWAITING_SIGNATURE", b"unverified\n")
    return hashlib.sha256(doc.encode("ascii")).hexdigest(), before


def capture(source_path, storage, *, source_id, store_id, raw, generation, key,
            ceiling, reserve):
    """Require pre-authorized Linux dev_t values and a dedicated ext4 mount."""
    check(os.geteuid() == 0 and source_id != store_id)
    check(all(type(n) is int and 0 < n < 10**18 for n in (raw, ceiling, reserve)))
    check(raw % 512 == 0 and type(key) is bytes and len(key) == 32)
    check(re.fullmatch("[1-9][0-9]{0,17}", generation))
    src, dst = Path(source_path), Path(storage)
    check(src.is_absolute() and src.resolve(strict=True) == src)
    check(dst.is_absolute() and dst.resolve(strict=True) == dst and dst.is_mount())
    st = src.lstat()
    check(stat.S_ISBLK(st.st_mode) and st.st_rdev == source_id)
    check(private(dst.lstat()) and dst.lstat().st_dev == store_id)
    check(command("findmnt", "-n", "-o", "FSTYPE", "-M", str(dst)).strip() == b"ext4")
    def sysdev(dev):
        return Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}").resolve(strict=True)
    disk, partition = sysdev(source_id), sysdev(store_id)
    check(not (disk/"partition").exists() and not any((disk/"slaves").iterdir()))
    check((partition/"partition").read_text().strip() == "2" and partition.parent != disk)
    check(not any((partition.parent/"slaves").iterdir()))
    check(any(re.fullmatch("usb[0-9]+", x) for x in partition.parts))
    check((disk/"ro").read_text().strip() == "1")
    check(not any((disk/"holders").iterdir()))
    for p in disk.glob("*/partition"):
        check((p.parent/"ro").read_text().strip() == "1")
        check(not any((p.parent/"holders").iterdir()))
    devs = {disk, *(p.parent for p in disk.glob("*/partition"))}
    occupied = {line.split()[2] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
    check(not any((d/"dev").read_text().strip() in occupied for d in devs))
    check(len(Path("/proc/swaps").read_text().splitlines()) == 1)
    check(command("findmnt", "-n", "-o", "FSROOT", "-M", str(dst)).strip() == b"/")
    options = command("findmnt", "-n", "-o", "OPTIONS", "-M", str(dst)).strip().split(b",")
    check({b"rw", b"nodev", b"nosuid", b"noexec"}.issubset(options))
    with open(src, "rb", buffering=0) as source:
        check(os.fstat(source.fileno()).st_rdev == source_id)
        check(source.seek(0, os.SEEK_END) == raw)
        return _generation(source, dst, store_id, raw, generation, key, ceiling, reserve)


def _generation(source, dst, store_id, raw, generation, key, ceiling, reserve):
    # Single-purpose process. A failed attempt stays quarantined and blocks reuse.
    parent = os.open(dst, os.O_DIRECTORY | os.O_NOFOLLOW)
    old = os.open(".", os.O_DIRECTORY)
    mask = os.umask(0o077)
    try:
        check(private(os.fstat(parent)) and os.fstat(parent).st_dev == store_id)
        check(re.fullmatch("[1-9][0-9]{0,17}", generation))
        name = "pending-" + generation
        os.mkdir(name, 0o700, dir_fd=parent)
        os.fsync(parent)
        fd = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            check(os.fstat(fd).st_dev == store_id and private(os.fstat(fd)))
            os.fchdir(fd)
            try:
                receipt = _write(source, raw, generation, key, ceiling, reserve)
                os.fsync(fd)
                return receipt
            except BaseException:
                try:
                    _put("FAILED", b"quarantine\n")
                    os.fsync(fd)
                except OSError:
                    pass  # A full or disconnected volume may not accept a marker.
                raise
        finally:
            os.fchdir(old)
            os.close(fd)
    finally:
        os.umask(mask)
        os.close(old)
        os.close(parent)
