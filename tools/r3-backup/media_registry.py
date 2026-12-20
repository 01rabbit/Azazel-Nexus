"""Offline media enrollment. Public verification only; no signing or device mutation."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CANDIDATE = "b19461f732a33b5f9f16a27adf6128be12ab25f2"
DOMAIN = "azazel-nexus-r3-media/v1"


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


def authorize(carrier, volume, *, slot, epoch, plan, public, reservation, sealed):
    first = proposal(carrier, slot=slot, epoch=epoch, plan=plan)
    raw, sig, pin = reservation
    verify(raw, sig, public=public, pin=pin, observed=first)
    final = proposal(carrier, slot=slot, epoch=epoch, plan=plan, volume=volume, parent=pin)
    raw, sig, pin = sealed
    verify(raw, sig, public=public, pin=pin, observed=final)
    return volume.mapper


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


def identify(snapshot, *, mount, excluded, approved):
    """Compare a trusted lsblk JSON snapshot with independent physical inventory.

    Input: lsblk -b -J -o NAME,TYPE,TRAN,WWN,SERIAL,SIZE,RO,PARTUUID,UUID,FSTYPE,MOUNTPOINTS
    excluded contains the hardware hashes for all boot/data/recovery dependencies.
    This narrow profile accepts one dedicated USB disk with one ext4 partition.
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
                    and len(parent["children"]) == 1 and not any(parent["mountpoints"])
                    and parent.get("ro") is False and node.get("ro") is False)
            require(node.get("type") == "part" and not children and slots == [mount]
                    and node.get("fstype") == "ext4" and type(node.get("size")) is int)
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
    return approved
