"""Offline media enrollment. Public verification only; no signing or device mutation."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CANDIDATE = "c6594f5df3f328d6ae2ec34f2d2802d9f456b42b"
DOMAIN = "azazel-nexus-r3-media/v2"


def require(ok):
    if not ok:
        raise ValueError("media registration rejected")


def digest(value):
    return sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def hexid(text):
    return type(text) is str and re.fullmatch("[0-9a-f]{64}", text) and int(text, 16)


def uuid_ok(s):
    return type(s) is str and str(UUID(s)) == s and UUID(s).int != 0


@dataclass(frozen=True)
class Carrier:
    hardware: str  # privacy-sensitive digest from independent hardware inventory
    partition: str
    filesystem: str
    capacity: int
    image_inode: int
    image_bytes: int
    external: bool
    system_dependency: bool

    def check(self):
        require(hexid(self.hardware) and uuid_ok(self.partition) and uuid_ok(self.filesystem))
        require(type(self.capacity) is int and self.capacity > 4 << 30)
        require(type(self.image_inode) is int and self.image_inode > 0)
        require(type(self.image_bytes) is int and self.image_bytes == 4 << 30)
        require(self.external is True and self.system_dependency is False)


@dataclass(frozen=True)
class Volume:
    luks: str
    mapper: str
    ext4: str

    def check(self):
        require(uuid_ok(self.luks) and uuid_ok(self.ext4) and self.ext4 != self.luks)
        require(type(self.mapper) is str and re.fullmatch(
            "CRYPT-LUKS2-" + UUID(self.luks).hex + "-[A-Za-z0-9_.-]{1,96}", self.mapper))


def proposal(carrier, *, slot, epoch, plan, volume=None, parent=None):
    """Canonical bytes for external owner approval; never infer approval from media."""
    require(type(carrier) is Carrier)
    carrier.check()
    require(slot in ("primary", "reserve") and type(epoch) is int and epoch > 0 and hexid(plan))
    if volume is None:
        require(parent is None)
    else:
        require(type(volume) is Volume and hexid(parent))
        volume.check()
    return canonical(dict(domain=DOMAIN, candidate=CANDIDATE, slot=slot, epoch=epoch,
                          phase="reserved" if volume is None else "sealed",
                          carrier=asdict(carrier), plan=plan, parent=parent,
                          volume=asdict(volume) if volume else None))


def verify(record, signature, *, public, pin, observed):
    """Pin and enrollment public key come from authenticated off-media records."""
    require(type(record) is bytes and len(record) < 4096 and type(signature) is bytes
            and len(signature) == 64 and type(public) is bytes and len(public) == 32)
    require(hexid(pin) and digest(record) == pin and record == observed)
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, record)
    except InvalidSignature:
        raise ValueError("media registration rejected") from None


def authorize(carrier, volume, *, slot, epoch, plan, public, reservation, sealed, current_epoch):
    require(type(current_epoch) is int and epoch == current_epoch)
    first = proposal(carrier, slot=slot, epoch=epoch, plan=plan)
    raw, sig, pin = reservation
    verify(raw, sig, public=public, pin=pin, observed=first)
    final = proposal(carrier, slot=slot, epoch=epoch, plan=plan, volume=volume, parent=pin)
    raw, sig, pin = sealed
    verify(raw, sig, public=public, pin=pin, observed=final)
    return volume


def distinct(a, b):
    for item in (a, b):
        item.check()
    require(a.hardware != b.hardware and a.partition != b.partition
            and a.filesystem != b.filesystem)


@dataclass(frozen=True)
class External:
    hardware: str
    partition: str
    filesystem: str
    capacity: int

    def bind(self, image_inode, image_bytes):
        bound = Carrier(self.hardware, self.partition, self.filesystem,
                        self.capacity, image_inode, image_bytes, True, False)
        bound.check()
        return bound


@dataclass(frozen=True)
class RescueESP:
    partition: str
    filesystem: str
    size: int


def identify(snapshot, *, mount, excluded, approved, rescue=None):
    """Compare a trusted lsblk JSON snapshot with independent physical inventory.

    Input: lsblk -b -J -o NAME,TYPE,TRAN,WWN,SERIAL,SIZE,RO,PARTUUID,UUID,FSTYPE,MOUNTPOINTS
    excluded contains the hardware hashes for all boot/data/recovery dependencies.
    A second partition requires explicit approval of an unmounted ESP.
    """
    from pathlib import PurePosixPath
    require(type(approved) is External and type(excluded) is frozenset and excluded
            and all(hexid(x) for x in excluded) and approved.hardware not in excluded)
    require(type(mount) is str and mount.startswith("/mnt/") and
            str(PurePosixPath(mount)) == mount and ".." not in PurePosixPath(mount).parts)
    hardware_ids, parts, filesystems, mounts = [], [], [], []
    matches = []
    def walk(node, parent=None):
        require(type(node) is dict)
        slots = node.get("mountpoints")
        children = node.get("children", [])
        require(type(slots) is list and type(children) is list)
        mounts.extend(x for x in slots if x)
        if node.get("partuuid"):
            parts.append(node["partuuid"].lower())
        if node.get("uuid"):
            filesystems.append(node["uuid"].lower())
        if node.get("type") == "disk":
            wwn, serial = node.get("wwn"), node.get("serial")
            if all(type(x) is str and x.strip() == x and x for x in (wwn, serial)):
                hardware_ids.append(digest(canonical([wwn, serial])))
        if mount in slots:
            require(parent and parent.get("type") == "disk" and parent.get("tran") == "usb"
                    and not any(parent["mountpoints"])
                    and parent.get("ro") is False and node.get("ro") is False)
            require(node.get("type") == "part" and not children and slots == [mount]
                    and node.get("fstype") == "ext4" and type(node.get("size")) is int)
            siblings = parent["children"]
            if rescue is None:
                require(len(siblings) == 1)
            else:
                require(type(rescue) is RescueESP and len(siblings) == 2
                        and siblings[1] is node and parent.get("pttype") == "gpt")
                esp = siblings[0]
                require(uuid_ok(rescue.partition) and type(rescue.filesystem) is str
                        and bool(re.fullmatch("[0-9A-F]{4}-[0-9A-F]{4}", rescue.filesystem))
                        and type(rescue.size) is int and rescue.size >= 256 << 20
                        and esp.get("type") == "part" and not esp.get("children")
                        and esp.get("mountpoints") == [None] and esp.get("fstype") == "vfat"
                        and esp.get("parttype") == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
                        and esp.get("partuuid") == rescue.partition
                        and esp.get("uuid") == rescue.filesystem and esp.get("size") == rescue.size)
            ids = [parent.get("wwn"), parent.get("serial")]
            require(all(type(x) is str and x.strip() == x and x for x in ids))
            matches.append(External(digest(canonical(ids)), node.get("partuuid"),
                                    node.get("uuid"), node["size"]))
        for child in children:
            walk(child, node)
    for node in snapshot["blockdevices"]:
        walk(node)
    require(matches == [approved] and mounts.count(mount) == 1 and
            hardware_ids.count(approved.hardware) == 1 and
            parts.count(approved.partition) == 1 and filesystems.count(approved.filesystem) == 1)
    require(hexid(approved.hardware) and uuid_ok(approved.partition) and
            uuid_ok(approved.filesystem) and approved.capacity > 4 << 30)
    if rescue is not None:
        require(parts.count(rescue.partition) == filesystems.count(rescue.filesystem.lower()) == 1)
    return approved


def check_pair(primary, reserve, *, current_epoch, plan, public):
    distinct(primary[0], reserve[0])
    volumes = []
    for slot, (disk, volume, reservation, sealed) in zip(("primary", "reserve"),
                                                         (primary, reserve)):
        volumes.append(authorize(disk, volume, slot=slot, epoch=current_epoch,
                        plan=plan, public=public, current_epoch=current_epoch,
                        reservation=reservation, sealed=sealed))
    require(len({s for v in volumes for s in (v.luks, v.ext4)}) == 4)
    return tuple(volumes)


def bind_image(snapshot, image, *, mount, excluded, approved, rescue=None):
    import os
    import stat
    from pathlib import Path
    chosen = identify(snapshot, mount=mount, excluded=excluded, approved=approved, rescue=rescue)
    part = next(p for d in snapshot["blockdevices"] for p in d.get("children", [])
                if p.get("mountpoints") == [mount])
    s = image.lstat()
    require(image.is_absolute() and image.resolve(strict=True) == image
            and image.parent == Path(mount) and stat.S_ISREG(s.st_mode)
            and s.st_nlink == 1 and s.st_uid == 0 and s.st_mode & 0o7777 == 0o600
            and s.st_blocks * 512 >= s.st_size)
    require(part.get("maj:min") == f"{os.major(s.st_dev)}:{os.minor(s.st_dev)}")
    return chosen.bind(s.st_ino, s.st_size), s.st_dev


def match_backing(status, device, carrier):
    import struct
    carrier.check()
    dev, ino, _, offset, limit = struct.unpack_from("=5Q", status)
    require((dev, ino, offset, limit) == (device, carrier.image_inode, 0, 0))


def inspect_volume(mount, device, carrier):
    import fcntl
    import os
    from pathlib import Path
    import subprocess
    st = mount.stat()
    sysdev = Path("/sys/dev/block") / f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
    mapper = (sysdev / "dm/uuid").read_text().strip()
    slave, = (sysdev / "slaves").iterdir()
    require(re.fullmatch("loop[0-9]+", slave.name))
    loop = Path("/dev") / slave.name
    fd = os.open(loop, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        require(os.fstat(fd).st_rdev == os.stat(loop).st_rdev)
        match_backing(fcntl.ioctl(fd, 0x4C05, bytes(232)), device, carrier)
    finally:
        os.close(fd)
    def probe(*args):
        return subprocess.check_output(args, text=True, timeout=10,
                 env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}).strip()
    fs = probe("blkid", "-p", "-s", "UUID", "-o", "value",
               "/dev/" + sysdev.resolve().name)
    observed = Volume(probe("cryptsetup", "luksUUID", loop), mapper, fs)
    observed.check()
    return observed


@dataclass(frozen=True)
class Enrollment:
    slot: str
    epoch: int
    current_epoch: int
    public: bytes
    reservation: tuple
    sealed: tuple


@dataclass(frozen=True)
class Authority:
    """Separate off-media input from the approved operator record."""
    public: bytes
    current_epoch: int
    reservation_pin: str
    sealed_pin: str
    slot: str


@dataclass(frozen=True)
class BoundVolume:
    carrier: Carrier
    device: int
    volume: Volume
    plan: str
    enrollment: Enrollment | None = None

    def verify_plan(self, requested, *, authority):
        e = self.enrollment
        require(type(e) is Enrollment and requested == self.plan)
        require(type(authority) is Authority and type(authority.public) is bytes
                and len(authority.public) == 32 and type(authority.current_epoch) is int
                and authority.slot == e.slot and authority.public == e.public
                and type(e.current_epoch) is int and authority.current_epoch == e.current_epoch
                and type(e.reservation) is tuple and len(e.reservation) == 3
                and type(e.sealed) is tuple and len(e.sealed) == 3
                and authority.reservation_pin == e.reservation[2]
                and authority.sealed_pin == e.sealed[2])
        authorize(self.carrier, self.volume, slot=e.slot, epoch=e.epoch,
                  plan=requested, public=authority.public, reservation=e.reservation,
                  sealed=e.sealed, current_epoch=authority.current_epoch)

    def recheck(self, mount):
        require(inspect_volume(mount, self.device, self.carrier) == self.volume)
