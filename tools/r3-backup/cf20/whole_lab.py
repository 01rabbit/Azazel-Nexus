"""Synthetic lab only. Never accept a device path or replace an existing file."""
import hashlib
from pathlib import Path
import stat


def check(ok):
    if not ok:
        raise ValueError("fixture mismatch")


def digest(f):
    f.seek(0)
    return hashlib.file_digest(f, "sha256").hexdigest()


def restore(source, expected, size):
    info = source.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_size == size == 64 << 20)
    with source.open("rb") as src:
        check(digest(src) == expected)
        src.seek(0)
        with Path("restored.img").open("x+b") as dst:
            while chunk := src.read(1024 * 1024):
                dst.write(chunk)
            check(dst.tell() == size and digest(dst) == expected)


if __name__ == "__main__":
    raw = Path("inner/whole.raw")
    pin = Path("cold.sha256").read_text().split()[0]
    size = Path("internal.img").stat().st_size
    # RCP-I13: retain both original expectations and cut the final GPT sector.
    short = Path("short.raw")
    import shutil
    with raw.open("rb") as src, short.open("xb") as dst:
        shutil.copyfileobj(src, dst)
        check(dst.tell() == size)
        dst.truncate(size - 512)
    check(short.stat().st_size == size - 512)
    try:
        restore(short, pin, size)
    except ValueError:
        check(not Path("restored.img").exists())
        print("CF20-TRUNCATED-SOURCE-REJECT-PASS")
    else:
        raise RuntimeError("accepted missing final sector")
    for src, sha, length in [(raw, "0"*64, size), (raw, pin, size-512),
                             (Path("cold.sha256"), pin, size)]:
        try:
            restore(src, sha, length)
        except ValueError:
            check(not Path("restored.img").exists())
        else:
            raise RuntimeError("accepted invalid source")
    restore(raw, pin, size)
    try:
        restore(raw, pin, size)
    except FileExistsError:
        print("CF20-WHOLE-NEGATIVES-PASS")
    else:
        raise RuntimeError("overwrote existing file")
