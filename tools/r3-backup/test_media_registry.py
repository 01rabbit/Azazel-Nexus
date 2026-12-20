from dataclasses import replace
from uuid import UUID
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import media_registry as m


def uid(i):
    return str(UUID(int=i))


disk = m.Carrier(m.digest(b"a"), uid(1), uid(2), 16 << 30, 123, 4 << 30, True, False)
vol = m.Volume(uid(3), "CRYPT-LUKS2-" + UUID(uid(3)).hex + "-test", uid(4))
options = dict(slot="primary", epoch=2, plan=m.digest(b"plan"))


def credentials():
    k = Ed25519PrivateKey.generate()
    def signed(data):
        return data, k.sign(data), m.digest(data)
    r = signed(m.proposal(disk, **options))
    s = signed(m.proposal(disk, **options, volume=vol, parent=r[2]))
    return dict(public=k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
                reservation=r, sealed=s, **options)


def test_valid():
    assert m.authorize(disk, vol, **credentials()) == vol.mapper


@pytest.mark.parametrize("change", [dict(hardware=m.digest(b"b")), dict(partition=uid(8)),
    dict(filesystem=uid(9)), dict(capacity=8 << 30), dict(image_inode=7), dict(image_bytes=1),
    dict(external=False), dict(system_dependency=True), dict(image_inode=True)])
def test_wrong_medium(change):
    with pytest.raises(ValueError):
        m.authorize(replace(disk, **change), vol, **credentials())


@pytest.mark.parametrize("change", [dict(luks=uid(8)), dict(ext4=uid(9)), dict(mapper=vol.mapper+"x")])
def test_wrong_volume(change):
    with pytest.raises(ValueError):
        m.authorize(disk, replace(vol, **change), **credentials())


@pytest.mark.parametrize("change", [dict(epoch=1), dict(slot="reserve"),
    dict(plan=m.digest(b"other")), dict(epoch=True)])
def test_stale(change):
    with pytest.raises(ValueError):
        m.authorize(disk, vol, **(credentials() | change))


@pytest.mark.parametrize("phase", ["reservation", "sealed"])
def test_tamper(phase):
    kw = credentials()
    raw, sig, pin = kw[phase]
    for altered in [(raw+b" ", sig, pin), (raw, sig[:-1], pin), (raw, sig, m.digest(b"x")),
                    (raw, credentials()[phase][1], pin)]:
        with pytest.raises(ValueError):
            m.authorize(disk, vol, **(kw | {phase: altered}))


def test_two_copies():
    other = replace(disk, partition=uid(5), filesystem=uid(6))
    with pytest.raises(ValueError):
        m.distinct(disk, other)
    m.distinct(disk, replace(other, hardware=m.digest(b"reserve")))


def test_external_selection():
    from copy import deepcopy
    target = "/mnt/fixture"
    part = dict(type="part", size=16 << 30, partuuid=uid(1), uuid=uid(2),
                mountpoints=[target], ro=False, fstype="ext4")
    usb = dict(type="disk", ro=False, tran="usb", children=[part],
               mountpoints=[None], wwn="fake-id", serial="fake-serial")
    pin = m.External(m.digest(m.canonical(["fake-id", "fake-serial"])),
                     uid(1), uid(2), 16 << 30)
    forbidden = frozenset({m.digest(b"root")})
    def choose(nodes, deny=forbidden):
        return m.identify({"blockdevices": nodes}, mount=target, excluded=deny, approved=pin)
    assert choose([usb]).bind(123, 4 << 30).hardware == pin.hardware
    for change in (dict(ro=True), dict(serial="other"), dict(tran="sata"),
                   dict(wwn=None), dict(children=[part, part]), dict(mountpoints=["/"])):
        with pytest.raises(ValueError):
            choose([usb | change])
    for change in (dict(uuid=uid(9)), dict(partuuid=uid(8)), dict(ro=True),
                   dict(mountpoints=[target, "[SWAP]"]), dict(children=[part])):
        with pytest.raises(ValueError):
            choose([usb | dict(children=[part | change])])
    clone = deepcopy(usb)
    clone["children"][0]["mountpoints"] = [None]
    with pytest.raises(ValueError):
        choose([usb, clone])
    with pytest.raises(ValueError):
        choose([usb], frozenset({pin.hardware}))
