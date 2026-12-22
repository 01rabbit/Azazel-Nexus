"""Only for the disposable synthetic job. No command accepts a device argument."""
from pathlib import Path
import os
import stat
import subprocess
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import media_registry as reg

KEYS = Path("keys") / "enrollment"


def observe():
    root = Path.cwd() / "vault"
    mount = str(root)
    # Synthetic bus metadata, real filesystem device and inode on a disposable VM.
    dev = root.stat().st_dev
    part = dict(type="part", size=16 << 30, partuuid=str(uuid.UUID(int=1)),
                uuid=str(uuid.UUID(int=2)), mountpoints=[mount], ro=False, fstype="ext4")
    usb = dict(type="disk", ro=False, tran="usb", children=[part], mountpoints=[None],
               wwn="fixture", serial="primary")
    pin = reg.External(reg.digest(reg.canonical(["fixture", "primary"])),
                       str(uuid.UUID(int=1)), str(uuid.UUID(int=2)), 16 << 30)
    rescue = None
    if not Path("replacement").exists():
        rescue = reg.RescueESP(str(uuid.UUID(int=3)), "1234-ABCD", 256 << 20)
        usb["pttype"] = "gpt"
        usb["children"].insert(0, dict(type="part", partuuid=rescue.partition,
            uuid=rescue.filesystem, size=rescue.size, fstype="vfat", mountpoints=[None],
            parttype="c12a7328-f81f-11d2-ba4b-00a0c93ec93b"))
    else:
        usb["serial"] = "recovery"
        part.update(partuuid=str(uuid.UUID(int=4)), uuid=str(uuid.UUID(int=5)))
        pin = reg.External(reg.digest(reg.canonical(["fixture", "recovery"])),
                           part["partuuid"], part["uuid"], part["size"])
    def bind():
        return reg.bind_image({"blockdevices": [usb]}, root / "disk", mount=mount,
                              excluded=frozenset({reg.digest(b"system")}), approved=pin, rescue=rescue)
    part["maj:min"] = "0:0"
    try:
        bind()
    except ValueError:
        print("refused wrong partition")
    else:
        raise RuntimeError("partition mismatch accepted")
    part["maj:min"] = f"{os.major(dev)}:{os.minor(dev)}"
    return bind()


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
    write("approval-" + name, reg.digest(record).encode())


def load(name):
    return read(name), read(name + ".sig"), read(name + ".pin").decode()


def stage(mode, plan):
    options = dict(slot="primary", epoch=2 if Path("replacement").exists() else 1, plan=plan)
    carrier, device = observe()
    epoch = int(read("epoch"))
    reg.require(epoch == options["epoch"])
    if mode == "reserve":
        write("fixture.key", os.urandom(32))
        signer = Ed25519PrivateKey.from_private_bytes(read("fixture.key"))
        write("public", signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        write("approval-key", read("public"))
        seal("reservation", reg.proposal(carrier, **options))
    public = read("public")
    first = load("reservation")
    reg.verify(first[0], first[1], public=public, pin=first[2],
               observed=reg.proposal(carrier, **options))
    if mode in ("reserve", "preformat"):
        print("verified reservation", mode)
        return
    from dataclasses import replace
    mount = Path("volume")
    try:
        reg.inspect_volume(mount, device, replace(carrier, image_inode=carrier.image_inode + 1))
    except ValueError:
        print("refused different backing", mode)
    else:
        raise RuntimeError("unexpected backing accepted")
    observed = reg.inspect_volume(mount, device, carrier)
    if mode == "enroll":
        seal("sealed", reg.proposal(carrier, **options, volume=observed, parent=first[2]))
        (KEYS / "fixture.key").unlink()
    expected = reg.authorize(carrier, observed, public=public, reservation=first,
                             sealed=load("sealed"), current_epoch=epoch, **options)
    print("verified sealed enrollment", mode)
    evidence = reg.Enrollment(options["slot"], options["epoch"], epoch,
                              public, first, load("sealed"))
    return reg.BoundVolume(carrier, device, expected, plan, evidence)


def authority():
    # Synthetic only: a real operator must authenticate these off-media.
    return reg.Authority(read("approval-key"), int(read("epoch")),
                         read("approval-reservation").decode(),
                         read("approval-sealed").decode(), "primary")
