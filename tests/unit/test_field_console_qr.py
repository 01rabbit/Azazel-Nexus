"""The field console's QR encoder and the access point joining read."""

from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "field_console"))
import console_state  # noqa: E402
import qr  # noqa: E402


@pytest.mark.parametrize("length, version", [(1, 1), (14, 1), (15, 2), (60, 4), (200, 10)])
def test_version_grows_with_the_payload(length, version):
    m = qr.encode(b"x" * length)
    assert len(m) == version * 4 + 17 and all(len(row) == len(m) for row in m)


def test_finder_patterns_timing_and_dark_module_are_in_place():
    m = qr.encode(b"WIFI:T:WPA;S:azazel-fl;P:password;;")
    n = len(m)
    for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
        assert m[cy][cx] and m[cy - 3][cx] and not m[cy - 2][cx]
    assert [m[6][i] for i in range(8, n - 8)] == [i % 2 == 0 for i in range(8, n - 8)]
    assert m[n - 8][8] is True


def test_too_long_is_refused():
    with pytest.raises(qr.QrTooLong):
        qr.encode(b"x" * 400)


def test_wifi_payload_escapes_the_special_characters():
    assert qr.wifi_payload('a;b', 'p:w"\\,') == b'WIFI:T:WPA;S:a\;b;P:p\\:w\\"\\\\\\,;;'


def _ap(tmp_path, psk_line):
    psk = tmp_path / "ap.psk"
    psk.write_text(psk_line, encoding="utf-8")
    conf = tmp_path / "ap.conf"
    conf.write_text(f"interface=wlan9\nssid=field-ap\nwpa=2\nwpa_psk_file={psk}\n", encoding="utf-8")
    return str(conf)


def test_ap_join_returns_the_passphrase_and_a_qr_image(tmp_path):
    out = console_state.ap_join(_ap(tmp_path, "00:00:00:00:00:00 field-pass\n"))
    assert out["state"] == "read" and out["ssid"] == "field-ap" and out["passphrase"] == "field-pass"
    assert out["qr"].startswith("data:image/svg+xml;base64,")
    assert base64.b64decode(out["qr"].split(",", 1)[1]).startswith(b"<svg")


def test_ap_join_says_so_when_only_the_derived_key_is_kept(tmp_path):
    out = console_state.ap_join(_ap(tmp_path, "00:00:00:00:00:00 " + "ab" * 32 + "\n"))
    assert out == {"state": "key_only", "ssid": "field-ap"}
