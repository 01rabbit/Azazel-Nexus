import pytest

from azazel_nexus_runtime import decoy_evidence as evidence


def test_intermediate_loss_withdraws_without_refresh(tmp_path):
    out = tmp_path / "proof"
    out.write_text("fixture")
    waits = []
    evidence._wait_for_refresh(waits.append, [], published=True, proc=tmp_path, out=out)
    assert waits[0] == 2 and sum(waits) == evidence.PERIOD_SECONDS
    assert not out.exists()


def fixture(tmp_path):
    net = tmp_path / "1/net"
    net.mkdir(parents=True)
    (net / "tcp").write_text("header\n" + "".join(
        f"0: 00000000:{port:04X} 00000000:0000 0A\n" for port in evidence.contract.DECOY_PORTS))
    (net / "dev").write_text("header\nheader\nwan0: 1\n")
    pid = tmp_path / "123"
    (pid / "net").mkdir(parents=True)
    (pid / "net/dev").write_text("header\nheader\nlo: 1\n")
    (pid / "status").write_text("Uid: 88 88 88 88\nState: S\n")
    shape = tmp_path / "shape"
    shape.write_text('{"interface":"wan0"}')
    sample = evidence.observe(proc=tmp_path, wan_file=shape, decoy_uid=88)
    assert sample.holds
    return sample, shape


def test_intermediate_presence_does_not_renew(tmp_path):
    sample, shape = fixture(tmp_path)
    out = tmp_path / "proof"
    out.write_text("old")
    waits = []
    evidence._wait_for_refresh(waits.append, [], published=True, proc=tmp_path, out=out,
                               witness=sample, wan_file=shape)
    assert out.read_text() == "old"
    assert len(waits) > 1 and sum(waits) == evidence.PERIOD_SECONDS


def test_stop_after_withdrawal(tmp_path):
    out = tmp_path / "proof"
    out.write_text("fixture")
    stopping = []
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        if not out.exists():
            stopping.append(True)

    evidence._wait_for_refresh(sleep, stopping, published=True, proc=tmp_path, out=out)
    assert waits == [2, 2]
    assert not out.exists()


@pytest.mark.parametrize(("path", "content"), [
    ("shape", None),
    ("shape", '{"interface":"wan1"}'),
    ("shape", "bad"),
    ("1/net/dev", "a\nb\nlo: 0\n"),
    ("123/status", None),
    ("123/status", "Uid: 99\n"),
    ("123/status", "Uid: 88\nState: Z\n"),
    ("123/net/dev", "a\nb\nlo: 0\nwan0: 1\n"),
    ("1/net/tcp", "header\n"),
])
def test_withdraw_on_loss_even_with_socket_activation(tmp_path, path, content):
    sample, shape = fixture(tmp_path)
    out = tmp_path / "proof"
    out.write_text("old")
    observed = []

    def tick(_):
        observed.append(out.exists())
        if len(observed) == 2:
            file = tmp_path / path
            if content is None:
                file.unlink()
            else:
                file.write_text(content)

    evidence._wait_for_refresh(tick, [], published=True, proc=tmp_path, out=out,
                               witness=sample, wan_file=shape)
    assert observed[:3] == [True, True, False]
    assert not out.exists()


def test_deep_shape_is_unavailable(tmp_path):
    sample, shape = fixture(tmp_path)
    shape.write_text("[" * 10000 + "]" * 10000)
    proof = tmp_path / "proof"
    proof.write_text("old")
    assert evidence.refresh(out=proof, proc=tmp_path, wan_file=shape,
                            decoy_uid=sample.uid) == "shape_not_ready"
    assert not proof.exists()


@pytest.mark.parametrize("status", [
    "Uid: 88 0 88 88\nState: S\n", "Uid: 88 88 88 88\nState: T\n",
    "Uid: 88 88 88 88\nState: t\n", "Uid: 88 88 88 88\nState: Z\n",
    "Uid: 88 88 88 88\nState: X\n", "Uid: 88 88 88 88\n",
    "Uid: 88 88 88 88\nState: S\nState: S\n",
])
def test_same_process_checks_on_both_paths(tmp_path, status):
    sample, shape = fixture(tmp_path)
    (tmp_path / "123/status").write_text(status)
    assert not evidence._still_separated(sample, tmp_path, shape)
    assert not evidence.observe(proc=tmp_path, wan_file=shape, decoy_uid=88).holds


def test_republication_is_logged(monkeypatch, capsys):
    outcomes = iter([False, True])
    monkeypatch.setattr(evidence.signal, "signal", lambda *args: None)
    monkeypatch.setattr(evidence, "refresh", lambda **kwargs: "holds")
    monkeypatch.setattr(evidence, "_wait_for_refresh", lambda *args, **kwargs: next(outcomes))
    monkeypatch.setattr(evidence, "_withdraw", lambda path: None)
    assert evidence.main([], rounds=range(2)) == 0
    assert capsys.readouterr().err.count("az-decoy-evidence: holds") == 2


@pytest.mark.parametrize("state", ["R", "S", "I", "D"])
def test_present_during_normal_activity(tmp_path, state):
    _, shape = fixture(tmp_path)
    (tmp_path / "123/status").write_text(f"Uid: 88 88 88 88\nState: {state} (fixture)\n")
    sample = evidence.observe(proc=tmp_path, wan_file=shape, decoy_uid=88)
    assert sample.holds and evidence._still_separated(sample, tmp_path, shape)
    out = tmp_path / "proof"
    out.write_text("old")
    assert evidence._wait_for_refresh(lambda _: None, [], published=True, proc=tmp_path,
                                      out=out, witness=sample, wan_file=shape)
    assert out.read_text() == "old"


@pytest.mark.parametrize("payload", [
    '{"interface":"other","interface":"wan0"}',
    '{"interface":"wan0","meta":{"a":1,"a":2}}',
    '{"interface":"wan0","n":NaN}',
    '{"interface":"wan0","n":1e999}',
])
def test_ambiguous_description_rejected(tmp_path, payload):
    sample, shape = fixture(tmp_path)
    shape.write_text(payload)
    assert not evidence.observe(proc=tmp_path, wan_file=shape, decoy_uid=88).holds
    out = tmp_path / "proof"
    out.write_text("old")
    evidence._wait_for_refresh(lambda _: None, [], published=True, proc=tmp_path,
                               out=out, witness=sample, wan_file=shape)
    assert not out.exists()


@pytest.mark.parametrize("value, holds", [("true", False), ("1.0", False), ("1", True)])
def test_description_preserves_types_but_ignores_key_order(tmp_path, value, holds):
    _, shape = fixture(tmp_path)
    shape.write_text('{"interface":"wan0","field":[1]}')
    sample = evidence.observe(proc=tmp_path, wan_file=shape, decoy_uid=88)
    assert sample.holds
    shape.write_text('{"field":[' + value + '], "interface":"wan0"}')
    assert evidence._still_separated(sample, tmp_path, shape) is holds


@pytest.mark.parametrize("address, accepted", [
    ("127.0.0.1", False), ("127.99.1.2", False), ("::1", False),
    ("::ffff:127.1.2.3", False), ("0.0.0.0", True), ("::", True),
    ("192.0.2.7", True), ("2001:db8::1", False),
    ("192.0.2.8", False), ("::ffff:192.0.2.7", True), ("::ffff:192.0.2.8", False),
])
def test_bind_address_checks_both_paths(tmp_path, address, accepted):
    import ipaddress
    import sys

    _, shape = fixture(tmp_path)
    shape.write_text('{"interface":"wan0","ipv4":"192.0.2.7"}')
    sample = evidence.observe(proc=tmp_path, wan_file=shape, decoy_uid=88)
    assert sample.holds
    packed = ipaddress.ip_address(address).packed
    raw = "".join(f"{int.from_bytes(packed[i:i+4], sys.byteorder):08X}"
                  for i in range(0, len(packed), 4))
    tcp = tmp_path / "1/net/tcp"
    rows = tcp.read_text().replace("00000000:", raw + ":")
    if len(packed) == 16:
        tcp.write_text("header\n")
        tcp = tcp.with_name("tcp6")
    tcp.write_text(rows)
    current = evidence.observe(proc=tmp_path, wan_file=shape, decoy_uid=88)
    assert current.holds is accepted
    out = tmp_path / "proof"
    out.write_text("old")
    evidence._wait_for_refresh(lambda _: None, [], published=True, proc=tmp_path,
                               out=out, witness=sample, wan_file=shape)
    assert out.exists() is accepted


@pytest.mark.parametrize("value", ['"127.1.2.3"', '"0.0.0.0"', '"224.0.0.1"', 'true', 'null'])
def test_invalid_wan_binding(tmp_path, value):
    _, shape = fixture(tmp_path)
    shape.write_text('{"interface":"wan0","ipv4":' + value + '}')
    assert not evidence.observe(proc=tmp_path, wan_file=shape, decoy_uid=88).holds
