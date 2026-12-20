from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from tools import os_edge_verifier as edge
from tools.os_guard_controller import Flow, Unsafe
from tools.os_guard_mirror import MirroredNft, PRIMARY, SECONDARY, mirrored
from tools.os_management_boundary import render


BOOT = "11111111-1111-4111-8111-111111111111"
ROOT = Path(__file__).resolve().parents[2] / "packaging/review/os-guard"


def fixture():
    flow = Flow("wan0", "192.0.2.2", "192.0.2.1", 80, "192.0.2.1")
    name, key, resource, mark = edge._identity("test", flow)
    task = dict(task_id=name, trace_id="test", owner_token="azazel-edge:" + name,
                status="active", action="redirect", mechanism="nft_flow_redirect",
                protocol="tcp", iface="wan0", source_ip=flow.source,
                destination_ip=flow.original, destination_port=80, redirect_port=18080,
                ct_mark=mark, resource_key=resource, flow_key=key, due_boot_id=BOOT,
                due_epoch=104, due_boottime_ns=7_000_000_000)
    policy = edge.Evidence("a" * 32, 1, 1_000_000_000, 9_000_000_000, True, True, True,
                           (edge.Approval(name, flow),))
    chain = dict(family="inet", table="azazel_edge", name="prerouting",
                 type="nat", hook="prerouting")
    rule = dict(family="inet", table="azazel_edge", chain="prerouting",
                comment=task["owner_token"], expr=edge._expressions(flow, mark))
    return (policy, dict(schema_version="azazel-release-ledger/v2", tasks=[task]),
            dict(nftables=[{"chain": chain}, {"rule": rule}]))


def check(policy, ledger, live):
    return edge.verify(policy, ledger, live, BOOT, 1_000_000_000, 100.0)


def test_boot_files_match_verified_renderer():
    hold = render(wan=("wan0",), protected=("br0",))
    assert (ROOT / "hold.nft").read_text() == mirrored(f"create table {PRIMARY}\n" + hold)
    unit = (ROOT / "azazel-os-hold.service").read_text()
    assert "Before=network-pre.target" in unit and "ExecStop" not in unit
    assert "Type=notify" in unit and "WatchdogSec=" in unit
    for drop_in in ("require-hold.conf", "protected-socket.conf"):
        lines = (ROOT / drop_in).read_text().splitlines()
        assert "BindsTo=azazel-os-hold.service" in lines
        assert "After=azazel-os-hold.service" in lines


def test_atomic_batch_and_two_readbacks(monkeypatch):
    run = Mock(side_effect=[b"", b"first", b"second", b"first", b""])
    monkeypatch.setattr(MirroredNft, "_run", run)
    backend = MirroredNft()
    backend.commit(f"flush set {PRIMARY} web4_77616e30\n")
    assert run.call_count == 1
    assert SECONDARY.encode() in run.call_args.args[1].encode()
    assert backend.fingerprint()
    with pytest.raises(Unsafe):
        backend.fingerprint()


def test_shorter_deadline_and_independent_approval():
    policy, ledger, live = fixture()
    snap = check(policy, ledger, live)
    assert snap.valid_until_ns == 5_000_000_000
    assert snap.approved_flows == (policy.approvals[0].flow,)
    ledger["tasks"][0]["due_boottime_ns"] = 3_000_000_000
    assert check(policy, ledger, live).valid_until_ns == 3_000_000_000
    assert not check(replace(policy, approvals=()), ledger, live).approved_flows


@pytest.mark.parametrize("key,value", [
    ("status", "prepared"), ("status", "released"), ("action", "throttle"),
    ("owner_token", "wrong"), ("iface", "br0"), ("destination_port", 22),
    ("due_boot_id", "wrong"), ("redirect_port", 8443), ("protocol", "udp"),
    ("ct_mark", 0), ("due_epoch", 100), ("due_epoch", float("nan")),
    ("due_boottime_ns", 1), ("due_boottime_ns", None), ("resource_key", "wrong"),
])
def test_ledger_cannot_grant(key, value):
    policy, ledger, live = fixture()
    ledger["tasks"][0][key] = value
    with pytest.raises(Unsafe):
        check(policy, ledger, live)


@pytest.mark.parametrize("index", range(6))
def test_live_scope_requires_every_expression(index):
    policy, ledger, live = fixture()
    live["nftables"][1]["rule"]["expr"].pop(index)
    with pytest.raises(Unsafe):
        check(policy, ledger, live)


def test_duplicate_or_missing_proof():
    policy, ledger, live = fixture()
    live["nftables"].append(live["nftables"][1])
    with pytest.raises(Unsafe):
        check(policy, ledger, live)
    with pytest.raises(Unsafe):
        edge._unique([("status", "released"), ("status", "active")])


def test_boot_identity_is_dedicated_and_unprivileged():
    unit = (ROOT / "azazel-os-hold.service").read_text().splitlines()
    for field in ("User", "Group"):
        assert [row for row in unit if row.startswith(field + "=")] == [
            field + "=azazel-os-hold"]
    for field in ("AmbientCapabilities", "CapabilityBoundingSet"):
        assert [row for row in unit if row.startswith(field + "=")] == [
            field + "=CAP_NET_ADMIN"]


def test_pinned_edge_cannot_authorize_ipv6():
    policy, ledger, live = fixture()
    flow = Flow("wan0", "2001:db8::2", "2001:db8::1", 80, "2001:db8::1")
    approval = replace(policy.approvals[0], flow=flow)
    with pytest.raises(Unsafe, match="IPv6"):
        check(replace(policy, approvals=(approval,)), ledger, live)
