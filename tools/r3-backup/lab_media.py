"""Only for the disposable synthetic job. No command accepts a device argument."""
from pathlib import Path
import os
import stat
import subprocess
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import media_registry as reg

KEYS = Path("keys")


def observe():
    # A hosted runner lacks a USB medium. Only its hardware fields are simulated.
    s = Path("disk").lstat()
    reg.require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                and s.st_mode & 0o777 == 0o600 and s.st_blocks * 512 >= s.st_size)
    return reg.Carrier(reg.digest(b"synthetic primary"), str(uuid.UUID(int=1)),
                       str(uuid.UUID(int=2)), 16 << 30, s.st_ino, s.st_size, True, False)


def volume():
    dev = Path("/sys/dev/block") / ("%d:%d" % (
        os.major(Path("volume").stat().st_dev), os.minor(Path("volume").stat().st_dev)))
    mapper = (dev / "dm/uuid").read_text().strip()
    slave, = (dev / "slaves").iterdir()
    loop = Path("/dev") / slave.name
    fs = subprocess.check_output(["findmnt", "-n", "-o", "UUID", "--mountpoint",
                                  str(Path("volume").absolute())], text=True).strip()
    luks = subprocess.check_output(["cryptsetup", "luksUUID", loop], text=True).strip()
    return reg.Volume(luks, mapper, fs)


def write(name, data):
    with (KEYS / name).open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def read(name):
    return (KEYS / name).read_bytes()


def seal(name, record):
    signer = Ed25519PrivateKey.from_private_bytes(read("fixture.key"))
    write(name, record)
    write(name + ".sig", signer.sign(record))
    write(name + ".pin", reg.digest(record).encode())


def load(name):
    return read(name), read(name + ".sig"), read(name + ".pin").decode()


def stage(mode, plan):
    options = dict(slot="primary", epoch=1, plan=plan)
    carrier = observe()
    if mode == "reserve":
        write("fixture.key", os.urandom(32))
        signer = Ed25519PrivateKey.from_private_bytes(read("fixture.key"))
        write("public", signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        seal("reservation", reg.proposal(carrier, **options))
    public = read("public")
    first = load("reservation")
    reg.verify(first[0], first[1], public=public, pin=first[2],
               observed=reg.proposal(carrier, **options))
    if mode in ("reserve", "preformat"):
        print("verified reservation", mode)
        return
    observed = volume()
    if mode == "enroll":
        seal("sealed", reg.proposal(carrier, **options, volume=observed, parent=first[2]))
        (KEYS / "fixture.key").unlink()
    expected = reg.authorize(carrier, observed, public=public, reservation=first,
                             sealed=load("sealed"), **options)
    print("verified sealed enrollment", mode)
    return expected
