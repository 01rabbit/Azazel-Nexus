import pytest
from replica_lab import copy, digest
import media_registry as reg
from uuid import UUID


def test_copy(tmp_path):
    src, dst = tmp_path / "in", tmp_path / "out"
    src.write_bytes(b"fixture")
    pin = digest(src)
    copy(src, dst, pin, size=7)
    with pytest.raises(ValueError):
        copy(src, dst, pin, size=7)
    assert dst.read_bytes() == b"fixture"


@pytest.mark.parametrize("kind", ["space", "short", "damage", "partial", "link"])
def test_bad_replica(tmp_path, kind):
    src, dst = tmp_path / "in", tmp_path / "out"
    src.write_bytes(b"fixture")
    pin = digest(src)
    if kind == "damage":
        src.write_bytes(b"damaged")
    if kind == "link":
        src.rename(tmp_path / "real")
        src.symlink_to("real")
    if kind == "partial":
        dst.with_suffix(".partial").touch()
    with pytest.raises((ValueError, FileExistsError)):
        copy(src, dst, pin, size=8 if kind == "short" else 7,
             free=0 if kind == "space" else None)
    assert not dst.exists()


def test_rescue_partition():
    target = "/mnt/synthetic"
    uid = lambda i: str(UUID(int=i))
    pin = reg.External(reg.digest(reg.canonical(["w", "s"])), uid(1), uid(2), 6 << 30)
    boot = reg.RescueESP(uid(3), "1234-ABCD", 256 << 20)
    esp = dict(type="part", partuuid=uid(3), uuid=boot.filesystem, size=boot.size,
               fstype="vfat", mountpoints=[None], parttype="c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
    part = dict(type="part", partuuid=uid(1), uuid=uid(2), fstype="ext4",
                size=pin.capacity, ro=False, mountpoints=[target])
    def choose(children, approval=boot):
        usb = dict(type="disk", pttype="gpt", tran="usb", wwn="w", serial="s",
                   ro=False, children=children, mountpoints=[None])
        return reg.identify({"blockdevices": [usb]}, mount=target, rescue=approval,
                            excluded=frozenset({reg.digest(b"internal")}), approved=pin)
    assert choose([esp, part]) == pin
    with pytest.raises(ValueError):
        choose([esp, part], None)
    for bad in [dict(uuid="FFFF-1234"), dict(mountpoints=["/boot"]),
                dict(partuuid=uid(4)), dict(children=[part]), dict(parttype="other")]:
        with pytest.raises(ValueError):
            choose([esp | bad, part])
    for layout in ([part], [part, esp], [esp, part, part]):
        with pytest.raises(ValueError):
            choose(layout)


def test_external_approval_signature():
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from replica_lab import approved_pin
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    import hashlib
    expected = hashlib.sha256(public).hexdigest()
    pin = bytes(32)
    sig = key.sign(pin)
    assert approved_pin(pin, sig, public, expected) == pin
    with pytest.raises(InvalidSignature):
        approved_pin(bytes([1])*32, sig, public, expected)
    with pytest.raises(InvalidSignature):
        approved_pin(pin, Ed25519PrivateKey.generate().sign(pin), public, expected)
    with pytest.raises(ValueError):
        approved_pin(pin, b"", public, expected)

    other = Ed25519PrivateKey.generate()
    fake = other.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ValueError):
        approved_pin(pin, other.sign(pin), fake, expected)
