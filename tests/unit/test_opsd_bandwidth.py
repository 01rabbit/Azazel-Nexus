"""Bandwidth limits through `az-opsd` (ADR-0028 D6 d, D8, PR D).

In-process evidence only. The host is a fake runner that answers `ip` and
`tc` and keeps `br0`'s qdiscs as a list; the lease file is synthetic, with
documentation addresses and hardware addresses made up for the test.

What none of this shows: that `tc` accepts these lines under
`CAP_NET_ADMIN` as `azops` on a real host, that the htb classes and the
policers hold traffic to the ceilings, or how they interact with Edge's
observation. Nothing here ran on hardware.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from azazel_nexus.audit import AuditLedger
from azazel_nexus_runtime import ops_bandwidth, ops_contract, opsd
from azazel_nexus_runtime.ops_bandwidth import IP, TC

REPO = Path(__file__).resolve().parents[2]
CONTEXT = {"session": "0123456789abcdef", "login_age_s": 30}
BOOT = "11111111-2222-3333-4444-555555555555"
#: Made-up hardware addresses (locally administered); they must never come back out.
HW = ("02:00:5e:10:00:01", "02:00:5e:10:00:02", "02:00:5e:10:00:03")


class FakeTc:
    """`ip -j address show dev br0` and `tc qdisc show` / `tc -batch -` on br0."""

    def __init__(self, root: Path):
        self.root = root
        self.lan = "172.16.0.254/24"
        self.bridge = True
        #: br0's qdiscs as `tc qdisc show` prints them.
        self.qdiscs = ["qdisc noqueue 0: root refcnt 2"]
        self.batches: list[str] = []
        self.calls: list[list[str]] = []
        self.fail_batch = False
        (root / "boot_id").write_text(BOOT + "\n")
        self.leases = root / "dnsmasq.leases"
        self.leases.write_text(
            f"1800000000 {HW[0]} 172.16.0.10 laptop-a 01:{HW[0]}\n"
            f"1800000000 {HW[1]} 172.16.0.11 * *\n"
            f"1800000000 {HW[2]} 198.51.100.7 outside *\n")

    def __call__(self, argv, stdin=None):
        self.calls.append(list(argv))
        if argv[0] == IP:
            if not self.bridge:
                return 1, ""
            local, prefix = self.lan.split("/") if self.lan else (None, None)
            info = [{"family": "inet", "local": local, "prefixlen": int(prefix)}] if local else []
            return 0, json.dumps([{"ifname": "br0", "addr_info": info}])
        if argv[1:] == ["qdisc", "show", "dev", "br0"]:
            return 0, "\n".join(self.qdiscs) + "\n"
        if argv[1:] == ["-batch", "-"]:
            self.batches.append(stdin)
            if self.fail_batch:
                return 1, ""
            for line in stdin.splitlines():
                if line == "qdisc del dev br0 root":
                    self.qdiscs = [q for q in self.qdiscs if " root " not in q and "parent a28:" not in q]
                    self.qdiscs.insert(0, "qdisc noqueue 0: root refcnt 2")
                elif line == "qdisc del dev br0 ingress":
                    self.qdiscs = [q for q in self.qdiscs if "ingress" not in q]
                elif line.startswith("qdisc replace dev br0 root handle a28: htb"):
                    self.qdiscs = [q for q in self.qdiscs if " root " not in q]
                    self.qdiscs.insert(0, "qdisc htb a28: root refcnt 2 r2q 10 default 0x10")
                elif line == "qdisc add dev br0 handle ffff: ingress":
                    self.qdiscs.append("qdisc ingress ffff: parent ffff:fff1 ----------------")
            return 0, ""
        raise AssertionError(argv)


def _bw(tmp_path, fake=None, clock=None):
    fake = fake or FakeTc(tmp_path)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    now = clock or [1000.0]
    bw = ops_bandwidth.Bandwidth(
        ops_bandwidth.BwHost(leases_path=str(fake.leases), boot_id_path=str(tmp_path / "boot_id"),
                             runner=fake),
        config_path=str(state / "bandwidth.json"), key_path=str(state / "bandwidth.key"),
        applied_path=str(state / "bandwidth-applied.json"), monotonic=lambda: now[0])
    return bw, fake, state, now


def _service(tmp_path, bw):
    ledger = AuditLedger(tmp_path / "ops.jsonl", private=True)
    ids = iter(f"{n:016x}" for n in range(1, 500))
    service = opsd.OpsService(ledger=ledger, verbs={v.name: v for v in opsd.bw_verbs(bw)},
                              clock=lambda: 1_800_000_000.0, request_id=lambda: next(ids),
                              tickers=(bw.tick,))
    return service, ledger


def _events(ledger):
    return [entry.event for entry in ledger]


def _state(service):
    reply = service.handle({"verb": "bw.state", "arguments": {}, "context": CONTEXT})
    assert reply["code"] == "bw_state_read", reply
    return reply["data"]


def _set(service, arguments):
    return service.handle({"verb": "bw.set", "arguments": arguments, "context": CONTEXT})


def _device(data, address):
    return [d for d in data["devices"] if d["address"] == address][0]


# -- the contract ----------------------------------------------------------------


def test_the_verbs_and_routes_are_in_the_contract_and_need_the_session_only():
    assert ops_contract.VERBS["bw.state"] is False and ops_contract.VERBS["bw.set"] is False
    assert ops_contract.UI_GET_ROUTES["/api/ops/bw-state"] == "bw.state"
    assert ops_contract.UI_ROUTES["/api/ops/bw-set"] == "bw.set"
    verbs = opsd.production_verbs(AuditLedger(Path("/nonexistent/ops.jsonl")))
    assert verbs["bw.state"].recorded is False and verbs["bw.set"].recorded is True


def test_every_reason_is_one_plain_sentence_and_every_code_is_known():
    for code, sentence in ops_contract.BW_NOTES_JA.items():
        assert re.fullmatch(r"[a-z_]+", code) and sentence.endswith("。") and sentence.count("。") == 1
        assert not re.search(r"[A-Za-z]", sentence), code
    source = (REPO / "runtime/src/azazel_nexus_runtime/ops_bandwidth.py").read_text(encoding="utf-8")
    reasons = (set(re.findall(r'"reason": "([a-z_]+)"', source))
               | set(re.findall(r'return "([a-z_]+)"', source))) - {"reconcile"}
    assert reasons <= set(ops_contract.BW_NOTES_JA), reasons - set(ops_contract.BW_NOTES_JA)
    codes = set(re.findall(r'Result\("(bw_[a-z_]+)"', source)) | {"bw_paused", "bw_resumed", "bw_saved"}
    assert codes <= set(ops_contract.RESULT_SENTENCES_JA), codes - set(ops_contract.RESULT_SENTENCES_JA)
    assert set(ops_contract.BW_ROLE_LABELS_JA) == set(ops_bandwidth.ROLE_IDS)


@pytest.mark.parametrize("arguments", [
    {}, {"roles": {}}, {"roles": {"root": {"down_kbit": 0, "up_kbit": 0}}},
    {"roles": {"guest": {"down_kbit": 31, "up_kbit": 0}}},
    {"roles": {"guest": {"down_kbit": 1_000_001, "up_kbit": 0}}},
    {"roles": {"guest": {"down_kbit": True, "up_kbit": 0}}},
    {"roles": {"guest": {"down_kbit": "1000", "up_kbit": 0}}},
    {"roles": {"guest": {"down_kbit": 1000}}},
    {"default_role": "nobody"}, {"enabled": 1}, {"enabled": True, "roles": {}},
    {"devices": {}}, {"devices": {"02:00:5e:10:00:01": {"name": "", "role": "guest"}}},
    {"devices": {"0123456789abcdef": {"name": "x", "role": "guest"},
                 "0123456789abcde0": {"name": "y", "role": "guest"}}},
    {"devices": {"0123456789abcdef": {"name": "<script>", "role": "guest"}}},
    {"devices": {"0123456789abcdef": {"name": "a" * 33, "role": "guest"}}},
    {"devices": {"0123456789abcdef": {"name": "x", "role": "guest", "mac": "x"}}},
    {"devices": {"0123456789abcdef": {"name": "x", "role": "guest"}}, "enabled": False},
    {"tc": "qdisc del dev eth0 root"},
])
def test_arguments_of_another_shape_are_refused_and_nothing_is_written(tmp_path, arguments):
    bw, fake, state, _ = _bw(tmp_path)
    service, ledger = _service(tmp_path, bw)
    assert _set(service, arguments) == {"code": "request_refused"}
    assert _events(ledger) == [] and fake.batches == []
    assert not (state / "bandwidth.json").exists()


# -- device identity ---------------------------------------------------------------


def test_no_hardware_address_reaches_the_answer_the_config_or_the_ledger(tmp_path):
    bw, fake, state, _ = _bw(tmp_path)
    service, ledger = _service(tmp_path, bw)
    data = _state(service)
    laptop = _device(data, "172.16.0.10")
    assert re.fullmatch(r"[0-9a-f]{16}", laptop["id"]) and laptop["host"] == "laptop-a"
    assert _set(service, {"devices": {laptop["id"]: {"name": "受付の PC", "role": "guest"}}})["code"] == "bw_saved"
    seen = json.dumps(_state(service)) + (state / "bandwidth.json").read_text(encoding="utf-8")
    seen += (tmp_path / "ops.jsonl").read_text(encoding="utf-8") + "".join(fake.batches)
    for hw in HW:
        assert hw not in seen and hw.replace(":", "") not in seen
    assert not re.search(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", seen, re.I)
    assert (state / "bandwidth.key").stat().st_mode & 0o777 == 0o600
    assert (state / "bandwidth.json").stat().st_mode & 0o777 == 0o600


def test_the_id_is_keyed_so_another_node_gives_another_id(tmp_path):
    one = ops_bandwidth.device_id(b"k" * 32, HW[0])
    assert one == ops_bandwidth.device_id(b"k" * 32, HW[0].upper())
    assert one != ops_bandwidth.device_id(b"j" * 32, HW[0])


def test_a_host_name_that_looks_like_a_hardware_address_or_markup_is_not_shown():
    leases = ops_bandwidth.parse_leases(
        f"0 {HW[0]} 172.16.0.10 {HW[1]} *\n0 {HW[1]} 172.16.0.11 <b>x</b> *\n"
        f"5 {HW[2]} 172.16.0.12 a *\n9 {HW[2]} 172.16.0.13 b *\nnot a lease\n", b"k" * 32)
    hosts = sorted((l.address, l.host) for l in leases.values())
    assert hosts == [("172.16.0.10", None), ("172.16.0.11", None), ("172.16.0.13", "b")]


# -- what is applied ---------------------------------------------------------------


def test_nothing_is_applied_until_an_operator_saves_something(tmp_path):
    bw, fake, _, now = _bw(tmp_path)
    service, ledger = _service(tmp_path, bw)
    service.tick()
    now[0] += 1000
    service.tick()
    data = _state(service)
    assert data["configured"] is False and data["default_role"] == "user" and data["limits"] is False
    assert fake.batches == [] and _events(ledger) == []


def test_a_device_s_role_puts_its_ceilings_on_br0_only_and_is_recorded(tmp_path):
    bw, fake, _, _ = _bw(tmp_path)
    service, ledger = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    reply = _set(service, {"devices": {laptop: {"name": "受付", "role": "guest"}}})
    assert reply["code"] == "bw_saved" and reply["data"] == {"status": "applied"}
    (batch,) = fake.batches
    lines = batch.splitlines()
    assert all(" dev br0 " in f" {line} " for line in lines)
    assert "qdisc replace dev br0 root handle a28: htb default 10" in lines
    assert "filter add dev br0 parent a28: protocol ip prio 1 u32 match ip src 172.16.0.254/32 flowid a28:2" in lines
    assert "class replace dev br0 parent a28:1 classid a28:100 htb rate 1000kbit ceil 1000kbit" in lines
    assert "filter add dev br0 parent a28: protocol ip prio 2 u32 match ip dst 172.16.0.10/32 flowid a28:100" in lines
    assert ("filter add dev br0 parent ffff: protocol ip prio 1 u32 match ip dst 172.16.0.254/32 "
            "action gact pass") in lines
    assert ("filter add dev br0 parent ffff: protocol ip prio 2 u32 match ip src 172.16.0.10/32 "
            "action police rate 512kbit burst 16000 drop") in lines
    # The unregistered device is in the default class (利用者, owner 2026-12-12),
    # not one of its own; the lease outside the bridge's network is ignored.
    assert "172.16.0.11" not in batch and "198.51.100.7" not in batch
    # Only tc and ip, never nft, never another interface.
    assert {argv[0] for argv in fake.calls} <= {TC, IP}
    assert not any(arg in ("eth0", "wan0") for argv in fake.calls for arg in argv)
    events = _events(ledger)
    assert [e["event_type"] for e in events] == ["ops.request", "ops.result"]
    assert events[0]["arguments"] == {"devices": {laptop: {"name": "受付", "role": "guest"}}}
    assert events[1]["result"] == "bw_saved" and events[1]["detail"]["devices_limited_down"] == 1
    data = _state(service)
    assert data["in_force"] is True and data["upload_in_force"] is True
    assert _device(data, "172.16.0.10")["registered"] is True


def test_a_default_role_limits_unregistered_devices_and_the_node_stays_unlimited(tmp_path):
    bw, fake, _, _ = _bw(tmp_path)
    service, _ = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    _set(service, {"devices": {laptop: {"name": "管理用", "role": "admin"}}})
    assert _set(service, {"default_role": "user"})["code"] == "bw_saved"
    lines = fake.batches[-1].splitlines()
    assert "class replace dev br0 parent a28:1 classid a28:10 htb rate 5000kbit ceil 5000kbit" in lines
    # The admin device escapes the default class to the unlimited one, both ways.
    assert "filter add dev br0 parent a28: protocol ip prio 2 u32 match ip dst 172.16.0.10/32 flowid a28:2" in lines
    assert ("filter add dev br0 parent ffff: protocol ip prio 2 u32 match ip src 172.16.0.10/32 "
            "action gact pass") in lines
    assert ("filter add dev br0 parent ffff: protocol ip prio 3 u32 match ip src 0.0.0.0/0 "
            "action police rate 2000kbit burst 25000 drop") in lines
    assert lines.index("filter add dev br0 parent ffff: protocol ip prio 1 u32 match ip dst "
                       "172.16.0.254/32 action gact pass") < len(lines)


def test_role_ceilings_change_every_device_of_the_role(tmp_path):
    bw, fake, _, _ = _bw(tmp_path)
    service, _ = _service(tmp_path, bw)
    data = _state(service)
    for address in ("172.16.0.10", "172.16.0.11"):
        _set(service, {"devices": {_device(data, address)["id"]: {"name": "", "role": "guest"}}})
    reply = _set(service, {"roles": {"guest": {"down_kbit": 2000, "up_kbit": 0}}})
    assert reply["code"] == "bw_saved"
    batch = fake.batches[-1]
    assert batch.count("htb rate 2000kbit ceil 2000kbit") == 2
    # No upload ceiling for the role: both pass the default role's policer.
    assert batch.count("action gact pass") == 3 and batch.count("police") == 1


def test_pause_removes_only_its_own_qdiscs_and_resume_puts_them_back(tmp_path):
    bw, fake, _, _ = _bw(tmp_path)
    service, ledger = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    assert _set(service, {"enabled": False})["code"] == "bw_paused"
    assert fake.batches[-1] == "qdisc del dev br0 root\nqdisc del dev br0 ingress\n"
    assert fake.qdiscs == ["qdisc noqueue 0: root refcnt 2"]
    data = _state(service)
    assert data["enabled"] is False and data["in_force"] is False
    assert _device(data, "172.16.0.10")["role"] == "guest"  # the settings are kept
    assert _set(service, {"enabled": True})["code"] == "bw_resumed"
    assert any(q.startswith("qdisc htb a28: root") for q in fake.qdiscs)
    assert [e["result"] for e in _events(ledger) if e["event_type"] == "ops.result"] == [
        "bw_saved", "bw_paused", "bw_resumed"]


def test_forgetting_a_device_returns_it_to_the_default(tmp_path):
    bw, fake, _, _ = _bw(tmp_path)
    service, _ = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    assert _set(service, {"devices": {laptop: None}})["code"] == "bw_saved"
    batch = fake.batches[-1]
    assert "172.16.0.10/32" not in batch  # back in the default role's class (利用者)
    assert "classid a28:10 htb rate 5000kbit ceil 5000kbit" in batch
    assert _set(service, {"devices": {laptop: None}})["code"] == "bw_device_unknown"
    assert _set(service, {"devices": {"0123456789abcdef": {"name": "", "role": "guest"}}})["code"] == (
        "bw_device_unknown")


# -- someone else's qdisc ------------------------------------------------------------


def test_a_foreign_root_qdisc_on_br0_is_never_replaced_or_deleted(tmp_path):
    bw, fake, _, _ = _bw(tmp_path)
    fake.qdiscs = ["qdisc htb 1: root refcnt 2 r2q 10 default 0x10"]
    service, _ = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    reply = _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    assert reply["code"] == "bw_saved_not_applied" and reply["data"]["reason"] == "qdisc_foreign"
    assert fake.batches == [] and fake.qdiscs == ["qdisc htb 1: root refcnt 2 r2q 10 default 0x10"]
    assert _state(service)["reason"] == "qdisc_foreign"


def test_a_foreign_ingress_qdisc_keeps_download_only(tmp_path):
    bw, fake, _, _ = _bw(tmp_path)
    fake.qdiscs.append("qdisc clsact ffff: parent ffff:fff1")
    service, _ = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    reply = _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    assert reply["code"] == "bw_saved_partly" and reply["data"]["reason"] == "ingress_foreign"
    batch = fake.batches[-1]
    assert "ingress" not in batch and "a28:" in batch
    assert "qdisc clsact ffff: parent ffff:fff1" in fake.qdiscs
    data = _state(service)
    assert data["in_force"] is True and data["upload_in_force"] is False and data["reason"] == "ingress_foreign"


def test_the_upstream_and_the_decoy_s_qdisc_are_never_named():
    """ADR-0029: the decoy owns the upstream's root qdisc. This module renders
    nothing for any interface but br0 and has no notion of the upstream."""
    source = (REPO / "runtime/src/azazel_nexus_runtime/ops_bandwidth.py").read_text(encoding="utf-8")
    code = re.sub(r'(?s)""".*?"""', "", source)
    named = set(re.findall(r'\bdev[ ",]+\{?(\w+)', code))
    assert named == {"LAN"}, named
    assert ops_bandwidth.LAN == "br0"
    assert "decoy_contract" not in code and "nft" not in code and "mark" not in code


# -- reconciliation ------------------------------------------------------------------


def test_a_lease_that_moves_is_followed_and_recorded_once(tmp_path):
    bw, fake, _, now = _bw(tmp_path)
    service, ledger = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    count = len(fake.batches)
    now[0] += ops_contract.BW_RECONCILE_S
    service.tick()
    assert len(fake.batches) == count  # in place: nothing run, nothing recorded
    fake.leases.write_text(f"1800000000 {HW[0]} 172.16.0.20 laptop-a *\n")
    now[0] += 1
    service.tick()
    assert len(fake.batches) == count  # not yet due
    now[0] += ops_contract.BW_RECONCILE_S
    service.tick()
    assert len(fake.batches) == count + 1 and "172.16.0.20/32" in fake.batches[-1]
    tail = _events(ledger)[-2:]
    assert tail[0]["verb"] == "bw.set" and tail[0]["arguments"] == {"reason": "reconcile"}
    assert tail[0]["session"] is None and tail[1]["result"] == "bw_reapplied"
    now[0] += ops_contract.BW_RECONCILE_S
    service.tick()
    assert len(fake.batches) == count + 1 and len(_events(ledger)) == 4


def test_qdiscs_that_went_away_are_put_back(tmp_path):
    bw, fake, _, now = _bw(tmp_path)
    service, _ = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    fake.qdiscs = ["qdisc noqueue 0: root refcnt 2"]
    now[0] += ops_contract.BW_RECONCILE_S
    service.tick()
    assert fake.batches[-1].startswith("qdisc replace dev br0 root handle a28: htb")


def test_after_a_reboot_the_saved_limits_are_applied_again(tmp_path):
    bw, fake, _, now = _bw(tmp_path)
    service, _ = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    (tmp_path / "boot_id").write_text("99999999-2222-3333-4444-555555555555\n")
    fake.qdiscs = ["qdisc noqueue 0: root refcnt 2"]
    restarted, _, _, _ = _bw(tmp_path, fake)
    service2, ledger2 = _service(tmp_path / "state", restarted)
    service2.tick()
    assert "qdisc add dev br0 handle ffff: ingress" in fake.batches[-1]
    assert _events(ledger2)[-1]["result"] == "bw_reapplied"


def test_an_ingress_qdisc_left_from_another_boot_is_not_taken_as_its_own(tmp_path):
    bw, fake, _, _ = _bw(tmp_path)
    service, _ = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    (tmp_path / "boot_id").write_text("99999999-2222-3333-4444-555555555555\n")
    _set(service, {"roles": {"guest": {"down_kbit": 1000, "up_kbit": 256}}})
    assert "qdisc del dev br0 ingress" not in fake.batches[-1]


def test_a_bridge_still_coming_up_after_boot_is_retried_not_recorded(tmp_path):
    bw, fake, _, now = _bw(tmp_path)
    service, ledger = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    count = len(_events(ledger))
    fake.bridge = False
    now[0] = 10.0  # ten seconds after a boot
    bw._next = 0.0
    service.tick()
    assert len(_events(ledger)) == count
    fake.bridge = True
    fake.qdiscs = ["qdisc noqueue 0: root refcnt 2"]
    now[0] += ops_contract.BW_RECONCILE_S
    service.tick()
    assert _events(ledger)[-1]["result"] == "bw_reapplied"


def test_a_lasting_failure_is_recorded_once(tmp_path):
    bw, fake, _, now = _bw(tmp_path)
    service, ledger = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    fake.qdiscs = ["qdisc noqueue 0: root refcnt 2"]
    fake.fail_batch = True
    for _ in range(4):
        now[0] += ops_contract.BW_RECONCILE_S
        service.tick()
    results = [e["result"] for e in _events(ledger) if e["event_type"] == "ops.result"]
    assert results == ["bw_saved", "bw_reapply_failed"]
    assert _events(ledger)[-1]["detail"]["reason"] == "tc_failed"


def test_without_the_bridge_nothing_is_run_and_the_reason_is_said(tmp_path):
    bw, fake, _, _ = _bw(tmp_path)
    service, _ = _service(tmp_path, bw)
    laptop = _device(_state(service), "172.16.0.10")["id"]
    fake.bridge = False
    reply = _set(service, {"devices": {laptop: {"name": "", "role": "guest"}}})
    assert reply["code"] == "bw_saved_not_applied" and reply["data"]["reason"] == "lan_missing"
    assert fake.batches == []
    assert _state(service)["reason"] == "lan_missing"


def test_a_corrupt_configuration_is_not_overwritten(tmp_path):
    bw, fake, state, _ = _bw(tmp_path)
    (state / "bandwidth.json").write_text("{not json")
    service, _ = _service(tmp_path, bw)
    assert service.handle({"verb": "bw.state", "arguments": {}, "context": CONTEXT})["code"] == "bw_unavailable"
    assert _set(service, {"enabled": False})["code"] == "bw_unavailable"
    assert (state / "bandwidth.json").read_text() == "{not json"


def test_the_host_runs_only_tc_and_ip(tmp_path):
    host = ops_bandwidth.BwHost(runner=lambda argv, stdin=None: (0, ""))
    with pytest.raises(ValueError):
        host.run(["/usr/sbin/nft", "-f", "-"])
    with pytest.raises(ValueError):
        host.run(["/bin/sh", "-c", "true"])
