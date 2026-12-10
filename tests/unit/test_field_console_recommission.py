"""One-button re-commissioning runner of the field console (prototype)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "field_console"))
import recommission as rc  # noqa: E402


@pytest.fixture
def paths(tmp_path, monkeypatch):
    run = tmp_path / "run"
    conf = tmp_path / "conf"
    conf.mkdir()
    monkeypatch.setattr(rc, "RUN_DIR", run)
    monkeypatch.setattr(rc, "STATE", run / "state.json")
    monkeypatch.setattr(rc, "LOG", run / "run.log")
    monkeypatch.setattr(rc, "SEQ_FILE", run / "approval-seq")
    monkeypatch.setattr(rc, "APPROVAL_FILE", run / "approval.json")
    monkeypatch.setattr(rc, "ROLES_FILE", conf / "network-roles.json")
    monkeypatch.setattr(rc, "SEED", conf / "owner.seed")
    monkeypatch.setattr(rc, "OWNER_PUB", conf / "owner.pub")
    monkeypatch.setattr(rc, "CM", tmp_path / "cm")
    monkeypatch.setattr(rc, "ACT", tmp_path / "act")
    return tmp_path


def write_roles(paths, devices):
    rc.ROLES_FILE.write_text(json.dumps({"schema": "azazel-field-console/network-roles/v1",
                                         "devices": devices}), encoding="utf-8")


def test_roles_become_preflight_answers_by_bus_id(paths, monkeypatch):
    write_roles(paths, [
        {"interface": "eth0", "kind": "builtin-wired", "role": "internal"},
        {"interface": "usb0", "kind": "usb-wired", "role": "external"},
        {"interface": "wlan0", "kind": "builtin-wifi", "role": "internal"},
        {"interface": "wlan1", "kind": "usb-wifi", "role": "unused"},
    ])
    buses = {"eth0": "0000:00:1f.6", "usb0": "2-3.1.1:1.0", "wlan0": "0000:02:00.0", "wlan1": "2-1:1.0"}
    monkeypatch.setattr(rc, "bus_id", lambda name: buses[name])
    rules, wan = rc.preflight_rules()
    assert wan == "usb0"
    answers = {r["match"]: r["answer"] for r in rules}
    assert answers[r"0000:00:1f\.6.*role"] == "protected_wired"
    assert answers[r"2\-3\.1\.1:1\.0.*role"] == "wan" or answers[r"2-3\.1\.1:1\.0.*role"] == "wan"
    assert answers[r"0000:02:00\.0.*role"] == "protected_ap"
    assert any(r["answer"] == "skip" and r["match"].startswith("2") and "1:1" in r["match"] for r in rules)
    assert rules[-6]["match"] == "role" and rules[-6]["answer"] == "skip"


def test_no_uplink_is_refused_in_plain_words(paths, monkeypatch):
    write_roles(paths, [{"interface": "eth0", "kind": "builtin-wired", "role": "internal"}])
    monkeypatch.setattr(rc, "bus_id", lambda name: "0000:00:1f.6")
    with pytest.raises(rc.StepFailed, match="外部"):
        rc.preflight_rules()


def test_start_writes_state_launches_once_and_refuses_while_running(paths):
    launched = []
    out = rc.start("full", launch=launched.append)
    assert out["status"] == "pending" and [s["name"] for s in out["steps"]][0] == "check"
    assert launched == [["systemctl", "start", "--no-block", rc.UNIT]]
    with pytest.raises(RuntimeError):
        rc.start("full", launch=launched.append)
    assert len(launched) == 1


def test_retry_after_reboot_resumes_but_early_failure_starts_over(paths):
    state = rc.new_state("full")
    for step in state["steps"]:
        step["status"] = "done"
        if step["name"] == "knowledge":
            step["status"] = "failed"
            break
    state["status"] = "failed"
    state["error"] = {"step": "knowledge", "code": "E-KNOWLEDGE"}
    rc.write_state(state)
    out = rc.start("full", launch=lambda cmd: None)
    statuses = {s["name"]: s["status"] for s in out["steps"]}
    assert statuses["reboot_b"] == "done" and statuses["knowledge"] == "todo"

    state = rc.new_state("full")
    state["steps"][3]["status"] = "failed"
    state["status"] = "failed"
    state["error"] = {"step": "commission", "code": "E-COMMISSION"}
    rc.write_state(state)
    out = rc.start("full", launch=lambda cmd: None)
    assert all(s["status"] == "todo" for s in out["steps"])


def test_a_failing_step_stops_with_its_code_and_later_steps_do_not_run(paths, monkeypatch):
    ran = []

    def ok(name):
        return lambda state: ran.append(name)

    def boom(state):
        raise rc.StepFailed("確認できませんでした。")

    funcs = {name: ok(name) for name in rc.STEP_FUNCS}
    funcs["preflight"] = boom
    monkeypatch.setattr(rc, "STEP_FUNCS", funcs)
    rc.write_state(rc.new_state("full"))
    assert rc.run_steps() == 1
    state = rc.read_state()
    assert ran == ["check", "archive"]
    assert state["status"] == "failed"
    assert state["error"]["code"] == "E-PREFLIGHT" and state["error"]["message"] == "確認できませんでした。"


def test_reboot_step_marks_then_finishes_after_a_new_boot(paths, monkeypatch):
    boots = iter(["boot-1", "boot-2"])
    monkeypatch.setattr(rc, "wait_activated", lambda limit=900: "granted=7, withheld=5")

    class FakeBootId:
        def read_text(self):
            return next(boots)

    monkeypatch.setattr(rc, "Path", lambda p: FakeBootId() if "boot_id" in str(p) else Path(p))
    state = {}
    with pytest.raises(rc.Rebooting):
        rc.step_reboot(state, "reboot_a")
    rc.step_reboot(state, "reboot_a")
    assert state["activation_results"]["reboot_a"] == "granted=7, withheld=5"


def test_overview_says_needed_when_roles_are_newer_than_the_commissioning(paths):
    rc.CM.mkdir()
    sig = rc.CM / "commissioning-proposal.sig"
    sig.write_bytes(b"x")
    write_roles(paths, [])
    os.utime(sig, (1000, 1000))
    os.utime(rc.ROLES_FILE, (2000, 2000))
    assert rc.overview()["needed"] is True
    os.utime(sig, (3000, 3000))
    assert rc.overview()["needed"] is False


def test_log_tail_never_shows_seed_or_fingerprint_lines(paths):
    rc.log("ok line")
    rc.log("host: pilot fingerprint abc")
    rc.log("seed path something")
    assert [l.split(" ", 1)[1] for l in rc.log_tail()] == ["ok line"]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_signature_is_made_with_openssl_and_verifies_with_the_product_verifier(paths):
    probe = subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519"], capture_output=True)
    if probe.returncode != 0:
        pytest.skip("this openssl has no Ed25519")
    seed = bytes(range(32))
    rc.SEED.write_text(seed.hex(), encoding="ascii")
    os.chmod(rc.SEED, 0o600)
    der = paths / "k.der"
    der.write_bytes(rc.DER_PREFIX + seed)
    pub = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", str(der), "-pubout", "-outform", "DER"],
                         capture_output=True, check=True).stdout
    rc.OWNER_PUB.write_text(pub[len(rc.SPKI_PREFIX):].hex(), encoding="ascii")
    if os.geteuid() != 0:
        pytest.skip("the seed check requires a root-owned file")
    payload = paths / "payload.json"
    payload.write_bytes(b'{"x": 1}')
    rc.SIGN_TMP = paths / "signtmp"
    rc.sign("commissioning", payload, paths / "out.sig")
    assert len((paths / "out.sig").read_bytes()) == 64


def test_lure_counts_self_tests_apart():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "lure"))
    import lure  # noqa: E402
    import tempfile
    import time
    now = time.time()
    with tempfile.TemporaryDirectory() as d:
        events = Path(d) / "events.jsonl"
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(now - 60))
        rows = [{"schema": "azazel-lure/event/v1", "at": stamp, "src": "172.16.0.254", "service": "http"},
                {"schema": "azazel-lure/event/v1", "at": stamp, "src": "172.16.0.23", "service": "telnet"}]
        events.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        s = lure.summary(events, now=now)
    assert s["last_24h"] == 2 and s["last_24h_self"] == 1 and s["self_sources"] == ["172.16.0.254"]


def test_approval_window_is_recorded_for_the_console_and_counted_down(paths):
    rc.RUN_DIR.mkdir()
    request = paths / "request.json"
    request.write_text(json.dumps({"approval_id": "fl-4", "approval_seq": 4, "granted_at": "2026-12-10T00:00:00Z",
                                   "expires_at": "2026-12-13T00:00:00Z", "node_digest": "x"}))
    assert rc.record_approval(request)["approval_id"] == "fl-4"
    assert "node_digest" not in json.loads(rc.APPROVAL_FILE.read_text())
    out = rc.overview(clock=lambda: 1797120000.0 - 3600 * 25)  # 2026-12-11T23:00Z
    assert out["approval_expires_at"] == "2026-12-13T00:00:00Z" and out["approval_seconds_left"] == 3600 * 25


def test_ap_light_reads_radio_and_clients_without_mac_or_passphrase(tmp_path):
    import console_state
    conf = tmp_path / "hostapd.conf"
    conf.write_text("interface=wlan9\nssid=field-ap\nchannel=6\nwpa=2\nwpa_key_mgmt=WPA-PSK\n"
                    "wpa_passphrase=do-not-show-me\n", encoding="utf-8")
    leases = tmp_path / "leases"
    leases.write_text("1797000000 02:00:00:00:00:01 172.16.0.50 phone-a *\n", encoding="utf-8")
    info = ("Interface wlan9\n\tssid field-ap\n\ttype AP\n"
            "\tchannel 6 (2437 MHz), width: 20 MHz (no HT), center1: 2437 MHz\n\ttxpower 22.00 dBm\n")
    dump = ("Station 02:00:00:00:00:01 (on wlan9)\n\tinactive time:\t120 ms\n\trx bytes:\t1000\n"
            "\ttx bytes:\t2000\n\tsignal:  \t-58 dBm\n\tconnected time:\t3700 seconds\n")

    def run(argv, timeout):
        return 0, dump if argv[-1] == "dump" else info

    out = console_state.ap_light(run, conf_path=str(conf), leases_path=str(leases))
    assert out["state"] == "read" and out["mode"] == "AP" and out["ssid"] == "field-ap"
    assert out["channel"] == 6 and out["width_mhz"] == 20 and out["security"] == "WPA2"
    assert out["stations"] == [{"address": "172.16.0.50", "name": "phone-a", "signal_dbm": -58,
                                "connected_s": 3700, "inactive_ms": 120, "rx_bytes": 1000, "tx_bytes": 2000}]
    flat = json.dumps(out)
    assert "02:00:00" not in flat and "do-not-show-me" not in flat


def test_advice_is_shown_in_japanese_and_unknown_sentences_stay_counted():
    import console_state
    table = {"Hostile activity": "敵対的な活動"}
    record = {"hypotheses": [{"statement": "Hostile activity", "alternative": "hostile_activity"},
                             {"statement": "Something the table lacks", "alternative": "x"}],
              "evidence_gaps": ["Edge would notify (Edge's own decision; Nexus does not know whether it was carried out)"],
              "recommendations": [], "text": "仮説:\n- [hostile_activity] Hostile activity"}
    console_state._mio_ja = lambda: table
    try:
        out = console_state.translate_advice(record)
    finally:
        del console_state._mio_ja
        import importlib
        importlib.reload(console_state)
    assert out["ja"]["hypotheses"] == ["敵対的な活動", "Something the table lacks"]
    assert out["ja"]["evidence_gaps"][0].startswith("Edge の判断は「通知する」")
    assert out["ja"]["text"] == "仮説:\n- 敵対的な活動"
    assert out["ja"]["untranslated"] == 1
    assert out["hypotheses"][0]["statement"] == "Hostile activity"


def test_the_shipped_translation_table_is_valid_json_of_strings():
    path = Path(__file__).resolve().parents[2] / "tools" / "field_console" / "mio_ja.json"
    table = json.loads(path.read_text(encoding="utf-8"))
    assert len(table) > 50 and all(isinstance(k, str) and isinstance(v, str) and v for k, v in table.items())


def test_edge_decisions_and_active_redirects_read_edges_own_record(tmp_path):
    import json as _json
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "field_console"))
    import console_state
    now = 1_800_000_000.0
    row = {"normalized": {"ingest_epoch": now - 10, "src_ip": "198.51.100.7", "target_port": 22,
                          "attack_type": "AZAZEL WAN SSH brute force", "sid": 9100001, "severity": 2},
           "enforcement": {"selected_action": "redirect", "result": "applied", "policy_reason": "x",
                           "metadata": {"selected_decoy_port": 12222, "release_due_epoch": now + 50,
                                        "release_owner_token": "azazel-edge:release-1"}}}
    path = tmp_path / "events.jsonl"
    path.write_text(_json.dumps(row) + "\n{bad\n")
    got = console_state.edge_decisions(str(path), now=now)
    assert got["alerts_24h"] == 1 and got["redirects_24h"] == 1 and got["recent"][0]["src"] == "198.51.100.7"
    chain = {"nftables": [{"rule": {"comment": "azazel-edge:release-1", "expr": [
        {"match": {"left": {"payload": {"field": "saddr"}}, "right": "198.51.100.7"}},
        {"match": {"left": {"payload": {"field": "dport"}}, "right": 22}},
        {"redirect": {"port": 12222}}]}}, {"rule": {"comment": "other", "expr": []}}]}
    redirects = console_state.active_redirects(lambda argv, t: (0, _json.dumps(chain)), got["recent"], now=now)
    assert redirects == [{"src": "198.51.100.7", "port": 22, "decoy_port": 12222, "seconds_left": 50}]


def test_lure_takes_the_attacker_from_the_relay_and_ignores_its_own_check():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "lure"))
    import lure
    assert lure._proxy_v1(b"PROXY TCP4 198.51.100.7 192.0.2.1 40000 22\r\n") == ("198.51.100.7", 40000, 22)
    for bad in (None, b"", b"PROXY TCP6 ::1 ::1 1 2\r\n", b"PROXY TCP4 x 192.0.2.1 1 2\r\n", b"PROXY TCP4 1.2.3.4 5.6.7.8 0 22\r\n"):
        assert lure._proxy_v1(bad) is None
