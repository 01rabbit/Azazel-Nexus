import hashlib
from pathlib import Path
from unittest.mock import Mock

import pytest

from tools import check_gateway_handoff as gate


def test_gateway_payload_pin_matches_checkout():
    assert gate.offline_bundle.reviewed_edge_digest(gateway=True) == (
        gate.PAYLOAD, gate.STEM + ".tar.gz")
    assert gate.PAYLOAD != "adef78e14f6dd431ba87846a63ec5cdc58b05a9059547491c67e3a0b47381b5b"
    for digest in (gate.WRAPPER, gate.MANIFEST, gate.PAYLOAD):
        assert len(bytes.fromhex(digest)) == 32


def test_gateway_rejects_pin_drift_before_reading(monkeypatch):
    monkeypatch.setattr(gate.offline_bundle, "reviewed_edge_digest", lambda **_: None)
    with pytest.raises(ValueError, match="pin drift"):
        gate.check(Path(gate.STEM + ".release.tar.gz"), Path("unused"))


@pytest.mark.parametrize("change", [None, "WRAPPER", "MANIFEST", "PAYLOAD"])
def test_each_layer_precedes_slot_validation(tmp_path, monkeypatch, change):
    slot = tmp_path / "slot"
    slot.mkdir()
    wrapper = tmp_path / (gate.STEM + ".release.tar.gz")
    for key, path in (
        ("WRAPPER", wrapper),
        ("MANIFEST", slot / (gate.STEM + ".manifest.json")),
        ("PAYLOAD", slot / (gate.STEM + ".tar.gz")),
    ):
        data = key.encode()
        monkeypatch.setattr(gate, key, hashlib.sha256(data).hexdigest())
        path.write_bytes(data + (b"!" if change == key else b""))
    monkeypatch.setattr(gate.offline_bundle, "reviewed_edge_digest",
                        lambda **_: (gate.PAYLOAD, gate.STEM + ".tar.gz"))
    verify = Mock()
    monkeypatch.setattr(gate.offline_bundle, "verify_edge_slot", verify)
    if change:
        with pytest.raises(ValueError, match="digest mismatch"):
            gate.check(wrapper, slot)
        verify.assert_not_called()
    else:
        gate.check(wrapper, slot)
        verify.assert_called_once_with(slot)


def test_preflight_reports_slot_refusal(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["check", "release", "slot"])
    monkeypatch.setattr(gate, "check", Mock(side_effect=gate.offline_bundle.BundleRefused("bad")))
    with pytest.raises(SystemExit) as error:
        gate.main()
    assert error.value.code == 1
    message = capsys.readouterr().err
    assert ".manifest.json.sig" in message and len(message.splitlines()) == 1


def test_preflight_does_not_claim_authentication(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["check", "release", "slot"])
    monkeypatch.setattr(gate, "check", Mock())
    gate.main()
    assert "signature not verified" in capsys.readouterr().out
