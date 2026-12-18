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
