"""Offline Linux replica verification. No device activation or secret input."""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replica_lab import import_copy, fingerprint
from stream_check_lab import inspect
from vault_stream import file_hash, parse, require, verified


def receipt(path, doc, generation, raw, expected):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 1024)
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == doc)
    fields = parse(data, generation)
    require(fields[1:3] == (raw, expected))
    return fields


def main(mode, doc, generation, length, expected, *extra):
    require(sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode)
    require(re.fullmatch("[1-9][0-9]{0,17}", length))
    require(re.fullmatch("[1-9][0-9]{0,17}", generation))
    require(all(re.fullmatch("[0-9a-f]{64}", v) for v in (doc, expected)))
    raw = int(length)
    require(raw % 512 == 0)
    here = Path.cwd().stat()
    require(here.st_uid == os.geteuid() and stat.S_IMODE(here.st_mode) == 0o700)
    os.umask(0o077)
    record = Path("incoming/unsigned.txt")
    if mode == "extract":
        path, pin, limit = extra
        image = Path(path)
        require(image.is_absolute() and image.resolve(strict=True) == image)
        require(re.fullmatch("[1-9][0-9]{0,17}", limit))
        require(re.fullmatch("[0-9a-f]{64}", pin))
        before = fingerprint(image)
        require(file_hash(image) == pin)
        import_copy("/usr/sbin/debugfs", path, doc, int(limit), raw,
                    Path("incoming"), generation, expected_raw_hash=expected)
        require(fingerprint(image) == before and file_hash(image) == pin)
        receipt(record, doc, generation, raw, expected)
        print("RECEIPT-MATCH-PENDING-SIGNATURE")
    elif mode == "stream":
        pub, mapping = extra
        require(re.fullmatch("/dev/mapper/[a-zA-Z0-9_+.-]+", mapping))
        require(stat.S_ISBLK(os.stat(mapping).st_mode))
        fields = receipt(record, doc, generation, raw, expected)
        args = (pub, doc, generation, "incoming/full.luks")
        require(verified(*args) == fields)
        inspect(mapping, fields)
        require(verified(*args) == fields)
        print("SIGNED-STREAM-MATCH")
    else:
        raise ValueError("unsupported mode")


if __name__ == "__main__":
    main(*sys.argv[1:])
