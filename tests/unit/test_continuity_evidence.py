from azazel_nexus_runtime import decoy_evidence as evidence


def test_intermediate_loss_withdraws_without_refresh(tmp_path):
    out = tmp_path / "proof"
    out.write_text("fixture")
    waits = []
    evidence._wait_for_refresh(waits.append, [], published=True, proc=tmp_path, out=out)
    assert waits[0] == 2 and sum(waits) == evidence.PERIOD_SECONDS
    assert not out.exists()


def test_intermediate_presence_does_not_renew(tmp_path):
    net = tmp_path / "1/net"
    net.mkdir(parents=True)
    (net / "tcp").write_text("header\n" + "".join(
        f"0: 00000000:{port:04X} 00000000:0000 0A\n" for port in evidence.contract.DECOY_PORTS))
    out = tmp_path / "proof"
    out.write_text("old")
    waits = []
    evidence._wait_for_refresh(waits.append, [], published=True, proc=tmp_path, out=out)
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
