"""Offline R3 review helper. Private trusted working directory; no activation."""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

Z = ["zstd", "-q", "-T1"]
PURPOSE = "r3-full/v1"


def require(ok):
    if not ok:
        raise ValueError("invalid input")


def file_hash(path):
    require(stat.S_ISREG(os.lstat(path).st_mode))
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def parse(data, expected_generation):
    fields = data.decode("ascii").split()
    require(len(fields) == 9 and data == (" ".join(fields) + "\n").encode())
    purpose, generation, codec, closed, packed, raw, raw_hash, cipher_hash, stream_hash = fields
    require(purpose == PURPOSE and codec == "zstd-3-T1")
    require(re.fullmatch("[1-9][0-9]{0,17}", generation))
    require(generation == expected_generation)
    for item in (closed, packed, raw):
        require(re.fullmatch("[1-9][0-9]{0,17}", item))
    for item in (raw_hash, cipher_hash, stream_hash):
        require(re.fullmatch("[a-f0-9]{64}", item))
    require(int(packed) < int(closed) and int(raw) % 512 == 0)
    return int(packed), int(raw), raw_hash, cipher_hash, int(closed), stream_hash


def verified(pub_pin, record_pin, generation, vault):
    # Pins must come from a separately trusted current-generation inventory.
    for name, limit in (("authority/doc", 1024), ("authority/pub", 4096),
                        ("authority/sig", 64)):
        s = os.lstat(name)
        require(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= limit)
    require(file_hash("authority/pub") == pub_pin)
    data = Path("authority/doc").read_bytes()
    require(hashlib.sha256(data).hexdigest() == record_pin)
    subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-rawin",
                    "-inkey", "authority/pub", "-in", "authority/doc",
                    "-sigfile", "authority/sig"], check=True, stdout=subprocess.DEVNULL)
    fields = parse(data, generation)
    require(os.lstat(vault).st_size == fields[4] and file_hash(vault) == fields[3])
    return fields


def measured(stream, target=None, limit=None):
    h = hashlib.sha256()
    count = 0
    while chunk := stream.read(1 << 20):
        count += len(chunk)
        require(limit is None or count <= limit)
        h.update(chunk)
        if target is not None:
            require(target.write(chunk) == len(chunk))
    return count, h.hexdigest()


def decode(mapping, fields):
    packed, raw, raw_hash, _, _, stream_hash = fields
    require(subprocess.check_output(["blockdev", "--getro", mapping]).strip() == b"1")
    require(int(subprocess.check_output(["blockdev", "--getsize64", mapping])) >= packed)
    with open(mapping, "rb") as src:
        h = hashlib.sha256()
        left = packed
        while left:
            chunk = src.read(min(left, 1 << 20))
            require(chunk)
            h.update(chunk)
            left -= len(chunk)
        require(h.hexdigest() == stream_hash)
    # Only a fresh directory on separate private scratch can receive output.
    os.mkdir("isolated", 0o700)
    name = "isolated/incomplete"
    with open(name, "xb") as dest, subprocess.Popen(
            ["head", "-c", str(packed), mapping], stdout=subprocess.PIPE) as part:
        with subprocess.Popen(Z + ["-d", "-M64MB", "-c"], stdin=part.stdout,
                              stdout=subprocess.PIPE) as dec:
            part.stdout.close()
            try:
                result = measured(dec.stdout, dest, raw)
            finally:
                dec.stdout.close()
            require(dec.wait() == 0 and part.wait() == 0 and result == (raw, raw_hash))
        dest.flush()
        os.fsync(dest.fileno())
    require(os.stat(name).st_size == raw and file_hash(name) == raw_hash)
    os.link(name, "isolated/verified.raw")
    os.unlink(name)
    fd = os.open("isolated", os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def main(args):
    os.umask(0o077)
    if args == ["probe"]:
        subprocess.run(["openssl", "version"], check=True, stdout=subprocess.DEVNULL)
        sample = b"offline" * 4096
        packed = subprocess.check_output(Z + ["-3", "-c"], input=sample)
        require(subprocess.check_output(Z + ["-d", "-c"], input=packed) == sample)
    elif args in (["count"], ["capture"]):
        with subprocess.Popen(Z + ["-3", "-c"], stdin=sys.stdin.buffer,
                              stdout=subprocess.PIPE) as proc:
            try:
                result = measured(proc.stdout, sys.stdout.buffer if args == ["capture"] else None)
            finally:
                proc.stdout.close()
            require(proc.wait() == 0)
        sys.stdout.buffer.flush()
        print(*result, file=sys.stderr)
    elif len(args) == 5 and args[0] == "verify":
        verified(*args[1:])
    elif len(args) == 6 and args[0] == "restore":
        decode(args[5], verified(*args[1:5]))
    else:
        raise ValueError("unsupported")


if __name__ == "__main__":
    main(sys.argv[1:])
