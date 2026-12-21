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
                reservation=r, sealed=s, current_epoch=2, **options)


def test_valid():
    assert m.authorize(disk, vol, **credentials()) == vol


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


def test_backing():
    import struct
    for i in range(5):
        row = [7, disk.image_inode, 0, 0, 0]
        row[i] += 1
        raw = struct.pack("=5Q", *row)
        if i == 2:
            m.match_backing(raw, 7, disk)
        else:
            with pytest.raises(ValueError):
                m.match_backing(raw, 7, disk)


def test_pair_and_epoch():
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    other = replace(disk, hardware=m.digest(b"other"), partition=uid(6), filesystem=uid(7))
    v = m.Volume(uid(8), "CRYPT-LUKS2-" + UUID(uid(8)).hex + "-second", uid(9))
    def enrolled(d, volume, slot, epoch=2):
        def sign(raw):
            return raw, key.sign(raw), m.digest(raw)
        args = options | dict(slot=slot, epoch=epoch)
        one = sign(m.proposal(d, **args))
        return d, volume, one, sign(m.proposal(d, **args, volume=volume, parent=one[2]))
    primary = enrolled(disk, vol, "primary")
    args = dict(current_epoch=2, plan=options["plan"], public=pub)
    assert m.check_pair(primary, enrolled(other, v, "reserve"), **args) == (vol, v)
    for bad in (enrolled(other, vol, "reserve"), enrolled(other, v, "primary"),
                enrolled(other, v, "reserve", 1), enrolled(disk, v, "reserve")):
        with pytest.raises(ValueError):
            m.check_pair(primary, bad, **args)
    old = enrolled(disk, vol, "primary", 1)
    with pytest.raises(ValueError):
        m.authorize(disk, vol, slot="primary", epoch=1, reservation=old[2], sealed=old[3], **args)


@pytest.mark.parametrize("old", ["b19461f732a33b5f9f16a27adf6128be12ab25f2", "99b6e81cebf7b3898cc3aef6d95cf9817de42bee"])
def test_previous_candidate_valid_signatures_rejected(monkeypatch, old):
    assert m.CANDIDATE == "c6594f5df3f328d6ae2ec34f2d2802d9f456b42b"
    with monkeypatch.context() as ctx:
        ctx.setattr(m, "CANDIDATE", old)
        args = credentials()
        assert m.authorize(disk, vol, **args) == vol
    with pytest.raises(ValueError):
        m.authorize(disk, vol, **args)


def test_previous_protocol_rejected(monkeypatch):
    with monkeypatch.context() as ctx:
        ctx.setattr(m, "DOMAIN", "azazel-nexus-r3-media/v1")
        args = credentials()
    with pytest.raises(ValueError):
        m.authorize(disk, vol, **args)


def test_registration_reverified_at_use():
    args = credentials()
    plan = args.pop("plan")
    signed = m.Enrollment(**args)
    bound = m.BoundVolume(disk, 1, vol, plan, signed)
    auth = m.Authority(signed.public, 2, signed.reservation[2], signed.sealed[2], "primary")
    bound.verify_plan(plan, authority=auth)
    swapped = m.digest(b"other")
    for bad in (m.BoundVolume(disk, 1, vol, plan),
                replace(bound, plan=swapped),
                replace(bound, enrollment=replace(signed, current_epoch=3)),
                replace(bound, enrollment=replace(signed, sealed=credentials()["sealed"]))):
        with pytest.raises(ValueError, match="media registration rejected"):
            bad.verify_plan(bad.plan, authority=auth)


@pytest.mark.parametrize("field,value", [
    ("public", bytes(32)), ("current_epoch", 1), ("current_epoch", True),
    ("slot", "reserve"), ("reservation_pin", "0"*64), ("sealed_pin", "0"*64)])
def test_external_approval(field, value):
    args = credentials()
    plan = args.pop("plan")
    e = m.Enrollment(**args)
    auth = m.Authority(e.public, 2, e.reservation[2], e.sealed[2], "primary")
    with pytest.raises(ValueError):
        m.BoundVolume(disk, 1, vol, plan, e).verify_plan(
            plan, authority=replace(auth, **{field: value}))


def test_foreign_signer_with_consistent_registration():
    a = credentials()
    b = credentials()
    plan = b.pop("plan")
    e = m.Enrollment(**b)
    auth = m.Authority(a["public"], 2, e.reservation[2], e.sealed[2], "primary")
    with pytest.raises(ValueError):
        m.BoundVolume(disk, 1, vol, plan, e).verify_plan(plan, authority=auth)
