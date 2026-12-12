"""The field console's users, roles and per-role bandwidth (usershape.py)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "field_console"))
import usershape  # noqa: E402

# Locally administered example addresses, not a real device.
A = "02:00:00:00:00:0a"
B = "02:00:00:00:00:0b"
LEASES = {A: ("172.16.0.150", "phone"), B: ("172.16.0.151", None)}


def _config(tmp_path):
    return usershape.load(tmp_path / "absent.json")


def test_defaults_and_view_never_show_a_mac(tmp_path):
    config = _config(tmp_path)
    v = usershape.view(config, LEASES, {A: {"signal_dbm": -40}})
    assert [r["id"] for r in v["roles"]] == usershape.ROLE_IDS
    text = json.dumps(v)
    assert A not in text and B not in text
    assert {d["role"] for d in v["devices"]} == {"user"} and usershape.device_id(A) in {d["id"] for d in v["devices"]}


def test_set_user_role_and_refusals(tmp_path):
    config = _config(tmp_path)
    usershape.update(config, LEASES, {"action": "set_user", "id": usershape.device_id(A), "name": "隊長", "role": "admin"})
    assert config["users"][A] == {"name": "隊長", "role": "admin"}
    for bad in ({"action": "set_user", "id": "nope", "name": "x", "role": "admin"},
                {"action": "set_user", "id": usershape.device_id(B), "name": "<b>", "role": "admin"},
                {"action": "set_user", "id": usershape.device_id(B), "name": "x", "role": "root"},
                {"action": "set_role", "id": "guest", "name": "g", "down_kbit": 10, "up_kbit": 64},
                {"action": "set_role", "id": "guest", "name": "g", "down_kbit": "1", "up_kbit": 64},
                {"action": "drop_table"}):
        with pytest.raises(usershape.Refused):
            usershape.update(config, LEASES, bad)
    usershape.update(config, LEASES, {"action": "forget_user", "id": usershape.device_id(A)})
    assert A not in config["users"]


def test_save_and_load_round_trip(tmp_path):
    path = tmp_path / "users.json"
    config = _config(tmp_path)
    usershape.update(config, LEASES, {"action": "set_role", "id": "guest", "name": "来客", "down_kbit": 2048, "up_kbit": 512})
    usershape.update(config, LEASES, {"action": "set_default_role", "role": "guest"})
    usershape.save(config, path)
    again = usershape.load(path)
    assert again["default_role"] == "guest" and again["roles"][3]["name"] == "来客"
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_plan_classes_filters_and_marks(tmp_path):
    config = _config(tmp_path)
    usershape.update(config, LEASES, {"action": "set_user", "id": usershape.device_id(A), "name": "", "role": "restricted"})
    p = usershape.plan(config, LEASES, "wan0")
    flat = [" ".join(c) for c in p["tc"]]
    assert any("classid 1:14 htb rate 1000kbit ceil 1000kbit" in c for c in flat)
    assert any("ip dst 172.16.0.150/32 flowid 1:14" in c for c in flat)
    assert any("ip dst 172.16.0.151/32 flowid 1:12" in c for c in flat)
    assert "set r_restricted { type ipv4_addr; elements = { 172.16.0.150 }; }" in p["nft"]
    assert "ct mark" not in p["nft"] and 'meta mark set 0x105' in p["nft"]
    wan = [" ".join(c) for c in p["wan_tc"]]
    assert any("classid 1:44 htb rate 512kbit" in c for c in wan) and any("handle 0x105 fw flowid 1:44" in c for c in wan)
    assert usershape.plan(config, LEASES, None)["wan_tc"] == []


def test_restart_is_limited_to_the_prototype_services_and_the_model_host():
    import console_state
    calls = []
    run = lambda argv, t: (calls.append(argv) or (0, ""))
    assert console_state.restart_service("azazel-edge-gateway", run)["ok"] is False
    assert console_state.restart_service("ssh", run)["ok"] is False
    assert calls == []
    assert console_state.restart_service("ollama", run) == {"ok": True, "unit": "ollama"}
    assert calls[-1] == ["systemctl", "restart", "--no-block", "ollama.service"]
    assert console_state._bytes("[not set]") is None and console_state._bytes("infinity") is None
    assert console_state._bytes("1048576") == 1048576


def test_role_marks_never_overwrite_another_mark_and_wan_comes_from_roles(tmp_path):
    import usershape
    config = usershape.load(tmp_path / "none.json")
    p = usershape.plan(config, {"aa:bb:cc:dd:ee:01": ("172.16.0.20", "phone")}, "wan0")
    marks = [l for l in p["nft"].splitlines() if "meta mark set" in l]
    assert marks and all("meta mark 0 meta mark set" in l for l in marks)
    roles = tmp_path / "roles.json"
    roles.write_text('{"devices": [{"interface": "br0", "role": "internal"}, {"interface": "usb0", "role": "external"}]}')
    assert usershape.wan_interface(run=lambda argv: "default via 1.2.3.4 dev other0", roles_file=roles) == "usb0"
    assert usershape.wan_interface(run=lambda argv: "default via 1.2.3.4 dev other0", roles_file=tmp_path / "x") == "other0"


def test_measure_reports_rate_between_samples():
    import json as _j
    import usershape
    usershape._SAMPLES.clear()
    config = usershape.load(__import__("pathlib").Path("/nonexistent"))
    byts = {"v": 0}
    def run(argv):
        return _j.dumps([{"handle": "1:14", "stats": {"bytes": byts["v"], "drops": 3}}])
    first = usershape.measure(config, None, run=run, now=100.0)
    assert first["restricted"]["down_kbps"] is None
    byts["v"] = 125000
    second = usershape.measure(config, None, run=run, now=110.0)
    assert second["restricted"]["down_kbps"] == 100.0 and second["restricted"]["down_drops"] == 3
