"""Detached Linux verifier. Only the authenticated local regular vault is opened."""
from pathlib import Path
import getpass
import os
import re
import resource
import secrets
import stat
import subprocess
import sys
import warnings
import termios

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_replica import receipt
from stream_check_lab import inspect
from vault_stream import file_hash, require, verified


def unlock_key():
    require(sys.stdin.isatty())
    # getpass uses the controlling terminal, which can differ from stdin.
    with open("/dev/tty", "rb", buffering=0) as tty:
        require(os.tcgetpgrp(tty.fileno()) == os.getpgrp())
        termios.tcflush(tty.fileno(), termios.TCIFLUSH)
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        token = getpass.getpass("Acquisition key (hex, hidden): ")
    require(re.fullmatch("[0-9a-f]{64}", token))
    return bytes.fromhex(token)


def run(pub, doc, generation, length, expected, read_key):
    require(sys.platform == "linux" and os.geteuid() == 0)
    require(sys.flags.isolated and sys.flags.dont_write_bytecode)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    for name in (".", "incoming", "authority"):
        st = os.lstat(name)
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode)==0o700)
    for name in ("incoming/full.luks", "incoming/unsigned.txt",
                 "authority/pub", "authority/doc", "authority/sig"):
        st = os.lstat(name)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022)
    require(re.fullmatch("[1-9][0-9]{0,17}", length))
    vault = "incoming/full.luks"
    args = (pub, doc, generation, vault)
    fields = receipt(Path("incoming/unsigned.txt"), doc, generation, int(length), expected)
    require(verified(*args) == fields)
    with open(vault, "rb") as source:
        require(source.read(8) == b"LUKS\xba\xbe\x00\x02")
    result = Path("detached-check")
    require(not os.path.lexists(result))
    # Only the owner supplies this value. Validate before creating any output.
    key = read_key()
    require(type(key) is bytes and len(key) == 32)
    subprocess.run(["cryptsetup", "open", "--type", "luks2", "--readonly",
                    "--test-passphrase", "--key-file", "-", vault],
                   input=key, check=True)
    result.mkdir(mode=0o700)
    header = result / "header.luks"
    subprocess.run(["cryptsetup", "luksHeaderBackup", vault,
                    "--header-backup-file", str(header)], check=True)
    header.chmod(0o600)
    with header.open("rb") as fp:
        os.fsync(fp.fileno())
    header_pin = file_hash(header)
    name = "r3-check-" + secrets.token_hex(12)
    mapping = "/dev/mapper/" + name
    subprocess.run(["cryptsetup","open","--type","luks2","--readonly",
                    "--header",str(header),"--key-file","-",vault,name],
                   input=key, check=True)
    try:
        del key
        require(stat.S_ISBLK(os.stat(mapping).st_mode))
        inspect(mapping, fields)
    finally:
        subprocess.run(["cryptsetup", "close", name], check=True)
    require(not os.path.lexists(mapping))
    require(file_hash(header)==header_pin and verified(*args)==fields)
    with (result / "verified.txt").open("x") as log:
        log.write(f"r3-stream/v1 {generation} {doc} {expected} {header_pin}\n")
        log.flush()
        os.fsync(log.fileno())
    print("DETACHED-STREAM-MATCH")


if __name__ == "__main__":
    require(len(sys.argv)==6)
    try:
        run(*sys.argv[1:], unlock_key)
    except (EOFError, KeyboardInterrupt):
        sys.exit("INPUT-OR-CHECK-INTERRUPTED")
    except Exception:
        sys.exit("DETACHED-CHECK-FAILED")
