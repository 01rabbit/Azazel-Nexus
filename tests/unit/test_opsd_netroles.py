"""Network role assignment through `az-opsd` (ADR-0028 D6 a, PR B).

In-process evidence only. The host is a synthetic sysfs tree under the test's
temporary directory and a fake runner that answers `ip` and `nft` and keeps
the bridge ports and the gateway tables it was told to change. Interface
names are synthetic.

What none of this shows: that `ip` and `nft` behave this way under
`CAP_NET_ADMIN` as `azops` on a real host, that the gateway forwards with
these rules, or that an operator can reach the console after a change.
Nothing here ran on hardware.
"""

from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import replace
from pathlib import Path

import pytest

from azazel_nexus.audit import AuditLedger
from azazel_nexus_runtime import ops_contract, ops_netroles, opsd
from azazel_nexus_runtime.ops_contract import FRESH_LOGIN_S, NET_NOTES_JA, NET_ROLLBACK_S
from azazel_nexus_runtime.ops_netroles import IP, NFT

REPO = Path(__file__).resolve().parents[2]
CONTEXT = {"session": "0123456789abcdef", "login_age_s": 30}
OLD = {"session": "0123456789abcdef", "login_age_s": FRESH_LOGIN_S + 1}
BOOT = "11111111-2222-3333-4444-555555555555"
SAVED_GATEWAY = ("table inet azazel_nexus_roles {\n\tchain input {\n"
                 "\t\ttype filter hook input priority filter; policy drop;\n"
                 '\t\tiifname "lo" accept\n\t}\n}\n')
#: Edge's enforcement table, Edge's Debian gateway tables and the retired decoy's.
FOREIGN = ("azazel_edge", "azazel_gateway", "azazel_decoy")
EDGE_GATEWAY = {("inet", "azazel_gateway"): "table inet azazel_gateway {\n\tchain forward {\n"
                "\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n",
                ("ip", "azazel_gateway_nat"): "table ip azazel_gateway_nat {\n}\n"}


class FakeHost:
    """A sysfs tree and a runner that keeps bridge ports and tables."""

    def __init__(self, root: Path):
        self.root = root
        self.sys_net = root / "sys/class/net"
        self.sys_net.mkdir(parents=True)
        self.calls: list[tuple[list[str], object]] = []
        self.addresses = {"br0": ["172.16.0.254/24"], "eth1": ["192.0.2.10/24"]}
        self.tables = {("inet", "azazel_edge"): "table inet azazel_edge {\n}\n",
                       **EDGE_GATEWAY,
                       ("inet", "azazel_nexus_roles"): SAVED_GATEWAY}
        self.fail: set[str] = set()
        self.fail_once: set[str] = set()
        self.ap = "wlan0"
        self.default_route = "eth1"
        self.boot = BOOT
        (root / "boot_id").write_text(BOOT + "\n")
        (root / "route").write_text("Iface\tDestination\n")
        (root / "tcp").write_text("  sl  local_address rem_address   st\n")
        (self.sys_net / "br0").mkdir()
        self.device("eth0", wired=True)
        self.device("eth1", wired=True, usb=True)
        self.device("wlan0", wired=False)
        self.device("wlan1", wired=False, usb=True)
        self.set_master("eth0", True)
        self.set_master("wlan0", True)
        self.set_route()

    def device(self, name, *, wired, usb=False, carrier="1"):
        real = self.root / ("devices/pci0/usb1" if usb else "devices/pci0") / "net" / name
        (real / "device").mkdir(parents=True)
        (real / "carrier").write_text(carrier + "\n")
        (real / "operstate").write_text("up\n")
        if not wired:
            (real / "wireless").mkdir()
        (self.sys_net / name).symlink_to(real)

    def set_master(self, name, on):
        link = self.sys_net / name / "master"
        if on and not link.is_symlink():
            link.symlink_to(self.sys_net / "br0")
        elif not on and link.is_symlink():
            link.unlink()

    def set_route(self):
        route = "Iface\tDestination\tGateway\n"
        if self.default_route:
            route += f"{self.default_route}\t00000000\t0102000A\n"
        (self.root / "route").write_text(route)

    def boot_id(self, value):
        (self.root / "boot_id").write_text(value + "\n")

    def __call__(self, argv, stdin=None):
        self.calls.append((list(argv), stdin))
        joined = " ".join(argv)
        if any(word in joined for word in self.fail):
            return 1, ""
        for word in sorted(self.fail_once):
            if word in joined:
                self.fail_once.discard(word)
                return 1, ""
        if argv[:3] == [IP, "-j", "-4"]:
            return 0, json.dumps([{"ifname": name, "addr_info": [
                {"family": "inet", "local": a.split("/")[0], "prefixlen": int(a.split("/")[1])}
                for a in addresses]} for name, addresses in self.addresses.items()])
        if argv[:3] == [IP, "-j", "route"]:
            return 0, json.dumps([{"dev": "eth1"}])
        if argv[:4] == [IP, "link", "set", "dev"]:
            name, action = argv[4], argv[5]
            if action == "master":
                self.set_master(name, True)
            elif action == "nomaster":
                self.set_master(name, False)
            return 0, ""
        if argv == [NFT, "list", "tables"]:
            return 0, "".join(f"table {f} {n}\n" for f, n in self.tables)
        if argv[:3] == [NFT, "list", "table"]:
            key = (argv[3], argv[4])
            return (0, self.tables[key]) if key in self.tables else (1, "")
        if argv == [NFT, "-f", "-"]:
            self.load(stdin)
            return 0, ""
        return 127, ""

    def load(self, script):
        for family, name in re.findall(r"^delete table (\S+) (\S+)$", script, re.M):
            self.tables.pop((family, name), None)
        for block in re.findall(r"^(table (\S+) (\S+) \{.*?^\}\n?)", script, re.M | re.S):
            self.tables[(block[1], block[2])] = block[0]

    def changes(self):
        return [argv for argv, _ in self.calls
                if argv[:3] == [IP, "link", "set"] or argv == [NFT, "-f", "-"]]


class Clock:
    def __init__(self):
        self.mono, self.wall = 1000.0, 1_800_000_000.0

    def advance(self, seconds):
        self.mono += seconds
        self.wall += seconds


@pytest.fixture
def node(tmp_path):
    fake = FakeHost(tmp_path / "host")
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    clock = Clock()

    def build():
        host = ops_netroles.Host(
            sys_net=str(fake.sys_net), proc_route=str(fake.root / "route"),
            proc_tcp=(str(fake.root / "tcp"),), boot_id_path=str(fake.root / "boot_id"),
            runner=fake, ap_interface=lambda: fake.ap)
        net = ops_netroles.NetRoles(host, pending_path=str(state / "net-pending.json"),
                                    monotonic=lambda: clock.mono, clock=lambda: clock.wall)
        ledger = AuditLedger(state / "ops.jsonl", private=True)
        ids = iter(f"{n:016x}" for n in range(1, 1000))
        service = opsd.OpsService(ledger=ledger, verbs={v.name: v for v in opsd.net_verbs(net)},
                                  clock=lambda: clock.wall, request_id=lambda: next(ids),
                                  tickers=(net.tick,))
        return service, net, ledger

    service, net, ledger = build()

    class Node:
        pass

    n = Node()
    n.fake, n.clock, n.state, n.build = fake, clock, state, build
    n.service, n.net, n.ledger = service, net, ledger
    n.pending = state / "net-pending.json"
    return n


ROLES = {"eth0": "internal", "eth1": "external", "wlan0": "internal", "wlan1": "unused"}
#: The keyboard dock's wired port joins the protected LAN; the built-in port leaves.
SWAP = {"eth0": "unused", "eth1": "external", "wlan0": "internal", "wlan1": "unused"}


def _ask(node, verb, arguments=None, context=CONTEXT):
    return node.service.handle({"verb": verb, "arguments": arguments or {}, "context": context})


def _events(ledger):
    return [entry.event for entry in ledger]


def _plan(node, roles):
    reply = _ask(node, "net.plan", {"roles": roles})
    return reply, reply.get("data", {}).get("plan")


# -- validation ------------------------------------------------------------------------


@pytest.mark.parametrize("roles", [
    None, [], {}, "eth0=external", {"eth0": "uplink"}, {"eth0": ["external"]},
    {"eth0; reboot": "unused"}, {"eth0 eth1": "unused"}, {"-eth0": "unused"},
    {"br0": "internal"}, {"a" * 16: "unused"}, {"eth0\n": "unused"}, {"": "unused"},
    {f"x{n}": "unused" for n in range(17)},
])
def test_roles_of_another_shape_are_refused_and_nothing_runs(node, roles):
    for verb, arguments in (("net.plan", {"roles": roles}),
                            ("net.apply", {"roles": roles, "plan": "0" * 64})):
        assert _ask(node, verb, arguments) == {"code": "request_refused"}
    assert node.fake.calls == [] and _events(node.ledger) == []


@pytest.mark.parametrize("arguments", [
    {"roles": ROLES}, {"roles": ROLES, "plan": "0" * 63}, {"roles": ROLES, "plan": "G" * 64},
    {"roles": ROLES, "plan": "0" * 64, "force": True},
])
def test_apply_needs_exactly_the_roles_and_a_plan_digest(node, arguments):
    assert _ask(node, "net.apply", arguments) == {"code": "request_refused"}
    assert node.fake.changes() == []


@pytest.mark.parametrize("verb", ["net.state", "net.confirm", "net.rollback"])
def test_the_other_net_verbs_take_no_arguments(node, verb):
    assert _ask(node, verb, {"roles": ROLES}) == {"code": "request_refused"}


def _codes(notes):
    return [(n["code"], n["interface"]) for n in notes]


@pytest.mark.parametrize("roles,error", [
    ({**ROLES, "eth0": "external"}, ("external_count", None)),
    ({**ROLES, "eth1": "unused"}, ("external_count", None)),
    ({**ROLES, "eth9": "internal"}, ("unknown_interface", "eth9")),
    ({k: v for k, v in ROLES.items() if k != "wlan1"}, ("role_missing", "wlan1")),
    ({**ROLES, "wlan1": "internal"}, ("ap_fixed", "wlan1")),
    ({**ROLES, "wlan0": "unused"}, ("ap_fixed", "wlan0")),
    ({**ROLES, "eth1": "unused", "wlan1": "external"}, ("external_no_address", "wlan1")),
])
def test_a_plan_says_why_it_cannot_be_applied(node, roles, error):
    reply, _ = _plan(node, roles)
    assert reply["code"] == "net_plan_blocked"
    assert error in _codes(reply["data"]["errors"])
    assert reply["data"]["steps"] == [] and reply["data"]["ruleset"] == ""


def test_the_access_point_radio_cannot_be_the_uplink(node):
    node.fake.addresses["wlan0"] = ["198.51.100.2/24"]
    reply, _ = _plan(node, {**ROLES, "eth1": "unused", "wlan0": "external"})
    assert ("external_is_ap", "wlan0") in _codes(reply["data"]["errors"])


def test_an_unplugged_device_without_a_role_is_harmless(node):
    reply, _ = _plan(node, {**ROLES, "eth7": "unused"})
    assert reply["code"] == "net_plan_ready"


def test_no_bridge_or_no_bridge_address_blocks(node):
    node.fake.addresses.pop("br0")
    reply, _ = _plan(node, ROLES)
    assert ("bridge_no_address", "br0") in _codes(reply["data"]["errors"])
    (node.fake.sys_net / "br0").rmdir()
    reply, _ = _plan(node, ROLES)
    assert ("bridge_missing", "br0") in _codes(reply["data"]["errors"])


def test_a_plan_warns_but_does_not_block(node):
    node.fake.default_route = "eth0"
    node.fake.set_route()
    (node.fake.root / "devices/pci0/usb1/net/eth1/carrier").write_text("0\n")
    reply, _ = _plan(node, SWAP)
    assert reply["code"] == "net_plan_ready"
    warnings = _codes(reply["data"]["warnings"])
    assert ("management_cut", "eth0") in warnings
    assert ("external_no_carrier", "eth1") in warnings
    assert ("no_internal_wired", None) in warnings
    assert ("recommission_needed", None) in warnings and ("until_reboot", None) in warnings


def test_every_note_is_one_sentence_and_has_a_message(node):
    for code, sentence in NET_NOTES_JA.items():
        assert re.fullmatch(r"[a-z_]+", code) and sentence.endswith("。"), code
        assert sentence.count("。") == 1, code
    source = (REPO / "runtime/src/azazel_nexus_runtime/ops_netroles.py").read_text()
    assert set(re.findall(r'_note\("([a-z_]+)"', source)) == set(NET_NOTES_JA)


# -- plan purity -----------------------------------------------------------------------


def test_state_and_plan_change_nothing_and_write_nothing(node):
    state = _ask(node, "net.state")
    assert state["code"] == "net_state_read"
    data = state["data"]
    assert data["current_roles"] == ROLES and data["pending"] is None
    assert data["ap_interface"] == "wlan0" and data["bridge"]["address"] == "172.16.0.254/24"
    assert {d["interface"]: d["kind"] for d in data["devices"]} == {
        "eth0": "builtin-wired", "eth1": "usb-wired", "wlan0": "builtin-wifi",
        "wlan1": "usb-wifi"}
    reply, digest = _plan(node, SWAP)
    assert reply["code"] == "net_plan_ready" and re.fullmatch(r"[0-9a-f]{64}", digest)
    assert reply["data"]["steps"] == [f"{IP} link set dev eth0 nomaster", f"{NFT} -f -"]
    assert node.fake.changes() == []
    assert all(argv[:2] in ([IP, "-j"], [NFT, "list"]) for argv, _ in node.fake.calls)
    assert _events(node.ledger) == [] and not node.pending.exists()
    # The same roles on the same node are the same plan.
    assert _plan(node, SWAP)[1] == digest


def test_make_plan_is_pure():
    snapshot = ops_netroles.Snapshot(devices=(
        ops_netroles.Device("eth0", False, False, True, "up", "br0", (), False, "本体 LAN"),
        ops_netroles.Device("eth1", False, True, True, "up", None, ("192.0.2.10/24",), True,
                            "USB LAN"),
    ), bridge_ipv4="172.16.0.254/24", bridge_exists=True, ap=None)
    first = ops_netroles.make_plan(snapshot, {"eth0": "internal", "eth1": "external"})
    second = ops_netroles.make_plan(snapshot, {"eth0": "internal", "eth1": "external"})
    assert first.digest == second.digest and first.ports == [] and first.errors == []


# -- the ruleset -------------------------------------------------------------------------


def test_the_ruleset_names_only_the_gateway_s_own_tables():
    text = ops_netroles.render_ruleset("eth1", "172.16.0.254/24")
    declared = set(re.findall(r"^table (\S+) (\S+)", text, re.M))
    assert declared == set(ops_netroles.NEXUS_TABLES) == {
        ("inet", "azazel_nexus_roles"), ("ip", "azazel_nexus_roles_nat")}
    assert all(word not in text for word in FOREIGN)
    assert 'oifname "eth1" ip saddr 172.16.0.0/24 masquerade' in text
    # No accept for the retired decoy's relay ports, and none for SSH or
    # HTTP arriving on the uplink.
    assert "12222" not in text and "18080" not in text and "dnat" not in text
    assert not re.search(r'iifname "eth1" tcp dport', text)
    for bad in ("eth1;", 'eth1"', "br0", "", "a" * 16):
        with pytest.raises(ValueError):
            ops_netroles.render_ruleset(bad, "172.16.0.254/24")


def test_the_module_names_no_foreign_table_in_its_code():
    """Docstrings may say what is never touched; no string the code uses does."""
    tree = ast.parse((REPO / "runtime/src/azazel_nexus_runtime/ops_netroles.py").read_text())
    docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                  if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef))
                  and node.body and isinstance(node.body[0], ast.Expr)
                  and isinstance(node.body[0].value, ast.Constant)}
    strings = [node.value for node in ast.walk(tree)
               if isinstance(node, ast.Constant) and isinstance(node.value, str)
               and id(node) not in docstrings]
    # One exception: Edge's gateway filter table name, compared against the
    # names `nft list tables` prints, to warn (never passed to a command).
    assert [s for s in strings if any(word in s for word in FOREIGN)] == ["azazel_gateway"]
    # Only `ip` and `nft`, by absolute path, ever run.
    with pytest.raises(ValueError):
        ops_netroles.Host(runner=lambda argv, stdin=None: (0, "")).run(["/bin/sh", "-c", "id"])


# -- apply, confirm, rollback -------------------------------------------------------------


def _apply(node, roles=SWAP, context=CONTEXT):
    _, digest = _plan(node, roles)
    return _ask(node, "net.apply", {"roles": roles, "plan": digest}, context)


def test_apply_changes_the_ports_and_tables_records_both_and_waits_for_confirm(node):
    reply = _apply(node)
    assert reply["code"] == "net_applied"
    assert reply["data"]["remaining_seconds"] == NET_ROLLBACK_S == 180
    assert node.fake.changes() == [[IP, "link", "set", "dev", "eth0", "nomaster"],
                                   [NFT, "-f", "-"]]
    assert not (node.fake.sys_net / "eth0/master").exists()
    assert ("inet", "azazel_edge") in node.fake.tables
    assert 'oifname "eth1"' in node.fake.tables[("ip", "azazel_nexus_roles_nat")]
    assert os.stat(node.pending).st_mode & 0o777 == 0o600
    pending = json.loads(node.pending.read_text())
    assert pending["removed"] == ["eth0"] and pending["added"] == []
    assert pending["tables_before"] == {"inet azazel_nexus_roles": SAVED_GATEWAY,
                                        "ip azazel_nexus_roles_nat": None}
    node.ledger.verify(require_terminated=True)
    request, result = _events(node.ledger)
    assert request["verb"] == "net.apply" and request["arguments"]["roles"] == SWAP
    assert request["arguments"]["plan"] == reply["data"]["plan"]
    assert request["login_age_s"] == 30
    detail = result["detail"]
    assert result["result"] == "net_applied" and result["exit_status"] == "ok"
    assert detail["ports_removed"] == ["eth0"] and detail["steps"][-1] == f"{NFT} -f -"
    assert re.fullmatch(r"[0-9a-f]{64}", detail["ruleset_sha256"])
    assert detail["tables_before_sha256"]["ip azazel_nexus_roles_nat"] is None
    assert pending["request_id"] == request["request_id"]
    state = _ask(node, "net.state")["data"]["pending"]
    assert state["remaining_seconds"] == 180 and state["roles"] == SWAP


def test_a_second_apply_waits_for_the_first(node):
    assert _apply(node)["code"] == "net_applied"
    before = len(node.fake.changes())
    assert _apply(node, ROLES)["code"] == "net_pending"
    assert len(node.fake.changes()) == before


def test_confirm_keeps_it_and_ends_the_wait(node):
    _apply(node)
    node.clock.advance(NET_ROLLBACK_S - 1)
    assert _ask(node, "net.confirm")["code"] == "net_confirmed"
    assert not node.pending.exists()
    node.clock.advance(3600)
    node.service.tick()
    assert node.fake.changes()[-1] == [NFT, "-f", "-"] and len(node.fake.changes()) == 2
    assert _ask(node, "net.confirm")["code"] == "net_nothing_pending"
    assert _ask(node, "net.rollback")["code"] == "net_nothing_pending"
    assert [e["result"] for e in _events(node.ledger) if e["event_type"] == "ops.result"] == [
        "net_applied", "net_confirmed", "net_nothing_pending", "net_nothing_pending"]


def test_rollback_undoes_exactly_what_apply_changed(node):
    _apply(node)
    node.fake.calls.clear()
    assert _ask(node, "net.rollback")["code"] == "net_rolled_back"
    assert node.fake.changes() == [[IP, "link", "set", "dev", "eth0", "master", "br0"],
                                   [NFT, "-f", "-"]]
    script = node.fake.calls[-1][1]
    assert SAVED_GATEWAY.rstrip("\n") in script
    assert set(re.findall(r"^(?:delete )?table (\S+) (\S+)", script, re.M)) == set(
        ops_netroles.NEXUS_TABLES)
    assert node.fake.tables[("inet", "azazel_nexus_roles")].startswith(
        SAVED_GATEWAY.rstrip("\n"))
    assert ("ip", "azazel_nexus_roles_nat") not in node.fake.tables
    assert ("inet", "azazel_edge") in node.fake.tables
    assert (node.fake.sys_net / "eth0/master").is_symlink() and not node.pending.exists()


def test_an_added_port_is_removed_again(node):
    node.fake.set_master("eth0", False)
    reply = _apply(node, ROLES)
    assert reply["code"] == "net_applied"
    assert node.fake.changes()[:2] == [[IP, "link", "set", "dev", "eth0", "master", "br0"],
                                       [IP, "link", "set", "dev", "eth0", "up"]]
    node.fake.calls.clear()
    assert _ask(node, "net.rollback")["code"] == "net_rolled_back"
    assert node.fake.changes()[0] == [IP, "link", "set", "dev", "eth0", "nomaster"]


def test_an_unconfirmed_apply_reverts_by_itself(node):
    _apply(node)
    node.clock.advance(NET_ROLLBACK_S - 1)
    node.service.tick()
    assert node.pending.exists()
    node.clock.advance(1)
    node.service.tick()
    assert not node.pending.exists()
    assert (node.fake.sys_net / "eth0/master").is_symlink()
    request, result = _events(node.ledger)[-2:]
    assert request["verb"] == "net.rollback" and request["arguments"] == {"reason": "timeout"}
    assert request["session"] is None and request["login_age_s"] is None
    assert result["result"] == "net_rolled_back" and result["detail"]["restored"] is True
    node.ledger.verify(require_terminated=True)


def test_a_late_confirm_reverts_and_says_so(node):
    _apply(node)
    node.clock.advance(NET_ROLLBACK_S)
    assert _ask(node, "net.confirm")["code"] == "net_confirm_too_late"
    assert not node.pending.exists() and (node.fake.sys_net / "eth0/master").is_symlink()


def test_the_revert_survives_a_restart_of_the_service(node):
    _apply(node)
    # A new process: new objects, the same state directory and ledger.
    service, net, ledger = node.build()
    service.tick()
    assert node.pending.exists()
    state = service.handle({"verb": "net.state", "arguments": {}, "context": CONTEXT})
    assert state["data"]["pending"]["remaining_seconds"] == NET_ROLLBACK_S
    node.clock.advance(NET_ROLLBACK_S + 5)
    service, net, ledger = node.build()
    service.tick()  # as main() does before serving
    assert not node.pending.exists() and (node.fake.sys_net / "eth0/master").is_symlink()
    assert _events(ledger)[-1]["result"] == "net_rolled_back"
    ledger.verify(require_terminated=True)


def test_after_a_reboot_nothing_is_run_and_the_record_says_why(node):
    _apply(node)
    node.fake.boot_id("99999999-2222-3333-4444-555555555555")
    node.fake.calls.clear()
    service, _, ledger = node.build()
    service.tick()
    assert node.fake.changes() == [] and not node.pending.exists()
    assert _events(ledger)[-1]["result"] == "net_reverted_by_reboot"


def test_a_failed_step_is_undone_at_once(node):
    node.fake.fail_once = {"-f"}
    reply = _apply(node)
    assert reply["code"] == "net_apply_failed"
    result = _events(node.ledger)[-1]
    assert result["exit_status"] == "failed" and result["detail"]["failed_step"] == f"{NFT} -f -"
    assert result["detail"]["restored"] is True and not node.pending.exists()
    assert (node.fake.sys_net / "eth0/master").is_symlink()


def test_a_failed_undo_is_kept_and_tried_again(node):
    node.fake.fail = {"-f", "master"}
    assert _apply(node)["code"] == "net_apply_failed_unrestored"
    assert node.pending.exists()
    node.fake.fail = set()
    node.clock.advance(ops_netroles.RETRY_S)
    node.service.tick()
    assert not node.pending.exists()
    assert _events(node.ledger)[-1]["result"] == "net_rolled_back"


def test_apply_refuses_when_the_node_changed_since_the_plan(node):
    _, digest = _plan(node, SWAP)
    node.fake.set_master("eth0", False)
    reply = _ask(node, "net.apply", {"roles": SWAP, "plan": digest})
    assert reply["code"] == "net_plan_changed" and node.fake.changes() == []
    assert not node.pending.exists()


def test_apply_changes_nothing_when_the_undo_cannot_be_saved(node):
    _, digest = _plan(node, SWAP)
    node.net.pending_path = str(node.state / "missing" / "net-pending.json")
    reply = _ask(node, "net.apply", {"roles": SWAP, "plan": digest})
    assert reply["code"] == "net_not_saved" and node.fake.changes() == []


def test_apply_changes_nothing_when_the_tables_cannot_be_read(node):
    _, digest = _plan(node, SWAP)
    node.fake.fail = {"list tables"}
    assert _ask(node, "net.apply", {"roles": SWAP, "plan": digest})["code"] == (
        "net_tools_unavailable")
    assert node.fake.changes() == [] and not node.pending.exists()


@pytest.mark.parametrize("saved", [
    "include \"/etc/shadow\"\n" + SAVED_GATEWAY,
    "table inet azazel_edge {\n}\n",
    "table inet azazel_gateway {\n}\n",
    SAVED_GATEWAY + "table inet azazel_edge {\n}\n",
])
def test_a_tampered_undo_is_not_loaded(node, saved):
    _apply(node)
    pending = json.loads(node.pending.read_text())
    pending["tables_before"]["inet azazel_nexus_roles"] = saved
    node.pending.write_text(json.dumps(pending))
    node.fake.calls.clear()
    assert _ask(node, "net.rollback")["code"] == "net_rollback_failed"
    assert [NFT, "-f", "-"] not in node.fake.changes()
    assert node.pending.exists()


def test_a_corrupt_pending_file_blocks_apply_and_is_reported(node):
    node.pending.write_text("{")
    assert _apply(node)["code"] == "net_pending"
    assert _ask(node, "net.state")["data"]["pending"] == {"unreadable": True}
    assert _ask(node, "net.rollback")["code"] == "net_rollback_failed"
    node.service.tick()
    assert node.fake.changes() == []


def test_no_call_ever_names_edge_s_or_the_decoy_s_table(node):
    _apply(node)
    _ask(node, "net.rollback")
    _apply(node)
    node.clock.advance(NET_ROLLBACK_S)
    node.service.tick()
    for argv, stdin in node.fake.calls:
        text = " ".join(argv) + (stdin or "")
        assert not any(word in text for word in FOREIGN), text
        assert argv[0] in (IP, NFT)
    # Edge's tables appeared by name only in `nft list tables` output, and are intact.
    assert node.fake.tables[("inet", "azazel_edge")] == "table inet azazel_edge {\n}\n"
    for key, text in EDGE_GATEWAY.items():
        assert node.fake.tables[key] == text


def test_edge_s_gateway_tables_are_untouched_and_their_presence_is_warned(node):
    reply, _ = _plan(node, SWAP)
    assert ("edge_gateway_rules", None) in _codes(reply["data"]["warnings"])
    assert _ask(node, "net.state")["data"]["edge_gateway_rules"] is True
    _apply(node)
    node.clock.advance(NET_ROLLBACK_S)
    node.service.tick()
    assert all(node.fake.tables[key] == text for key, text in EDGE_GATEWAY.items())
    for key in EDGE_GATEWAY:
        node.fake.tables.pop(key)
    reply, _ = _plan(node, SWAP)
    assert ("edge_gateway_rules", None) not in _codes(reply["data"]["warnings"])


def test_the_reboot_is_said_in_the_confirm_and_the_plan():
    assert "再起動すると前の割り当てに戻る" in ops_contract.RESULT_SENTENCES_JA["net_confirmed"]
    assert "再起動すると前の割り当てに戻ります" in NET_NOTES_JA["until_reboot"]


# -- freshness (D4) and the record ------------------------------------------------------


def test_apply_and_confirm_need_a_fresh_login_and_rollback_does_not(node):
    _, digest = _plan(node, SWAP)
    assert _ask(node, "net.apply", {"roles": SWAP, "plan": digest}, OLD) == {
        "code": "login_again"}
    assert node.fake.changes() == [] and _events(node.ledger) == []
    assert _ask(node, "net.apply", {"roles": SWAP, "plan": digest})["code"] == "net_applied"
    assert _ask(node, "net.confirm", {}, OLD) == {"code": "login_again"}
    assert node.pending.exists()
    assert _ask(node, "net.rollback", {}, OLD)["code"] == "net_rolled_back"
    assert _ask(node, "net.plan", {"roles": SWAP}, OLD)["code"] == "net_plan_ready"
    assert _ask(node, "net.state", {}, OLD)["code"] == "net_state_read"
    assert {name: ops_contract.VERBS[name] for name in ops_contract.VERBS
            if name.startswith("net.")} == {"net.state": False, "net.plan": False,
                                             "net.apply": True, "net.confirm": True,
                                             "net.rollback": False}


def test_records_show_net_operations_with_allowlisted_fields_only(node):
    _apply(node)
    _ask(node, "net.rollback")
    records = opsd.records_verb(node.ledger).run({}).data["records"]
    assert [r["verb"] for r in records][:2] == ["net.rollback", "net.rollback"]
    assert all(set(r) == set(ops_contract.RECORD_FIELDS) for r in records)
    assert all(r["unit"] is None for r in records)


def test_the_access_point_radio_is_read_from_hostapd(tmp_path, monkeypatch):
    monkeypatch.setattr(opsd, "_OWNER_UID", os.getuid())
    path = tmp_path / "azazel-gateway.conf"
    path.write_text("interface=wlan0\nbridge=br0\nssid=field\n")
    assert opsd.read_ap_interface(str(path)) == "wlan0"
    path.write_text("interface=wlan0 ; reboot\nssid=field\n")
    assert opsd.read_ap_interface(str(path)) is None
    assert opsd.read_ap_interface(str(tmp_path / "absent")) is None


RADIO = {"mode": "ap", "freq_mhz": 5180, "channel": 36, "band": "5 GHz", "width_mhz": 80,
         "txpower_dbm": 20.0, "stations": 2}


def test_the_access_point_card_reads_its_radio_without_names_or_secrets(tmp_path, monkeypatch):
    """`net.state` carries the card's facts (owner, 2026-12-12): no passphrase, no interface name."""
    monkeypatch.setattr(opsd, "_OWNER_UID", os.getuid())
    fake = FakeHost(tmp_path / "host")
    (fake.sys_net / "wlan1" / "ifindex").write_text("7\n")
    conf = tmp_path / "azazel-gateway.conf"
    conf.write_text("interface=wlan1\nssid=field-ap\nwpa=2\nwpa_key_mgmt=WPA-PSK\n"
                    "wpa_passphrase=correct horse battery\n")
    asked = []
    status = opsd.read_ap_status(str(conf), str(fake.sys_net), radio=lambda i: (asked.append(i), RADIO)[1])
    assert asked == [7] and "wpa_passphrase" not in json.dumps(status)
    host = ops_netroles.Host(sys_net=str(fake.sys_net), runner=fake, ap_interface=lambda: "wlan1",
                             ap_status=lambda: status)
    data = ops_netroles.NetRoles(host, pending_path=str(tmp_path / "p.json")).state({}).data
    assert data["ap"] == {"state": "read", "kind": "usb-wifi", "ssid": "field-ap", "security": "WPA2",
                          "broadcasting": True, "channel": 36, "band": "5 GHz", "width_mhz": 80,
                          "txpower_dbm": 20.0, "stations": 2}
    assert "wlan1" not in json.dumps(data["ap"]) and "correct horse" not in json.dumps(data)
    # A radio that is not an access point now, or one that cannot be read.
    stopped = dict(status, radio=dict(RADIO, mode="station", freq_mhz=None))
    assert ops_netroles.ap_public(stopped, host.snapshot())["broadcasting"] is False
    unread = opsd.read_ap_status(str(conf), str(fake.sys_net), radio=lambda i: (_ for _ in ()).throw(ValueError()))
    shown = ops_netroles.ap_public(unread, host.snapshot())
    assert shown["broadcasting"] is None and shown["stations"] is None and shown["ssid"] == "field-ap"
    assert opsd.read_ap_status(str(tmp_path / "absent")) == {"state": "ap_not_configured"}
    assert ops_netroles.ap_public({"state": "ap_not_configured"}, host.snapshot()) == {"state": "ap_not_configured"}
    assert ops_netroles.ap_public(None, host.snapshot()) == {"state": "ap_unreadable"}


def test_the_radio_s_reply_is_read_into_channel_band_width_and_power():
    import struct

    from azazel_nexus_runtime import wireless_mode

    fields = {5: struct.pack("I", 3), 38: struct.pack("I", 2437), 159: struct.pack("I", 1),
              98: struct.pack("i", 1700)}
    assert wireless_mode.radio_fields(fields) == {"mode": "ap", "freq_mhz": 2437, "channel": 6,
                                                  "band": "2.4 GHz", "width_mhz": 20, "txpower_dbm": 17.0}
    assert wireless_mode.radio_fields({5: struct.pack("I", 2)}) == {
        "mode": "station", "freq_mhz": None, "channel": None, "band": None, "width_mhz": None,
        "txpower_dbm": None}
    assert [wireless_mode.channel_of(f) for f in (2484, 5180, 5955, 1234)] == [
        (14, "2.4 GHz"), (36, "5 GHz"), (1, "6 GHz"), None]
    # The station dump is counted; its attributes (a station's address among them) are not read.
    source = (REPO / "runtime/src/azazel_nexus_runtime/wireless_mode.py").read_text()
    counting = source[source.index("def _station_count"):source.index("def channel_of")]
    assert "_attributes" not in counting and "NL80211_ATTR_MAC" not in source


def test_nexus_decides_nothing_the_module_reads_no_alert_or_record():
    """Roles come from the operator's request only (CONTRIBUTING.md)."""
    tree = ast.parse((REPO / "runtime/src/azazel_nexus_runtime/ops_netroles.py").read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(("." * node.level) + (node.module or ""))
    assert imported <= {"__future__", "hashlib", "ipaddress", "json", "os", "re",
                        "subprocess", "time", "dataclasses", "datetime", "typing",
                        ".ops_contract"}


# -- the unit -------------------------------------------------------------------------------


def _ops_profile():
    from azazel_nexus_runtime.hardening import OPS_PROFILES

    (profile,) = OPS_PROFILES
    return profile


def test_the_unit_holds_cap_net_admin_and_netlink_and_nothing_more():
    from azazel_nexus_runtime.hardening import render_unit

    lines = render_unit(_ops_profile()).splitlines()
    for line in ("User=azops", "CapabilityBoundingSet=CAP_NET_ADMIN",
                 "AmbientCapabilities=CAP_NET_ADMIN", "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
                 "IPAddressDeny=any", "NoNewPrivileges=yes", "ProtectSystem=strict",
                 "ReadWritePaths=/var/lib/azazel/state/ops"):
        assert line in lines, line
    assert not any(line.startswith(("PrivateNetwork=", "SupplementaryGroups=", "IPAddressAllow=",
                                    "ExecStartPre=")) for line in lines)
    committed = (REPO / "packaging/systemd/azazel-opsd.service").read_text()
    assert committed == render_unit(_ops_profile())


@pytest.mark.parametrize("change", [
    {"capability_bounding_set": ()},
    {"capability_bounding_set": ("CAP_NET_ADMIN", "CAP_NET_RAW")},
    {"capability_bounding_set": ("CAP_SYS_ADMIN",)},
    {"capability_bounding_set": ("CAP_DAC_OVERRIDE",)},
    {"address_families": ("AF_UNIX",)},
    {"address_families": ("AF_UNIX", "AF_NETLINK", "AF_PACKET")},
    {"address_families": ("AF_UNIX", "AF_NETLINK", "AF_INET")},
    {"extra": (("PrivateNetwork", "yes"),)},
    {"account": "root"},
    {"read_write_paths": ("/var/lib/azazel/state/ops", "/etc/systemd/system")},
])
def test_the_privilege_is_pinned(change):
    with pytest.raises(ValueError):
        replace(_ops_profile(), **change)


def test_no_other_unit_may_take_cap_net_admin():
    from azazel_nexus_runtime.hardening import ALL_PROFILES

    # ADR-0029 D4: the decoy's table and delay, and the WAN Suricata's packet
    # ring, each pinned to exactly its set in `_check_decoy_unit`.
    decoy_pins = {"azazel-decoy-shape.service": ("CAP_NET_ADMIN",),
                  "azazel-wan-suricata.service": ("CAP_NET_RAW", "CAP_NET_ADMIN")}
    for profile in ALL_PROFILES:
        if profile.unit == "azazel-opsd.service":
            continue
        if profile.unit in decoy_pins:
            assert profile.capability_bounding_set == decoy_pins[profile.unit]
            with pytest.raises(ValueError):
                replace(profile, capability_bounding_set=(
                    *decoy_pins[profile.unit], "CAP_SYS_ADMIN"))
            continue
        assert "CAP_NET_ADMIN" not in profile.capability_bounding_set
        with pytest.raises(ValueError):
            replace(profile, capability_bounding_set=("CAP_NET_ADMIN",))


# -- the UI's routes ----------------------------------------------------------------------------


class FakeOps:
    def __init__(self):
        self.calls = []

    def request(self, verb, arguments, context):
        self.calls.append((verb, arguments, context))
        return {"code": "net_state_read" if verb == "net.state" else "net_plan_ready",
                "data": {"plan": "0" * 64}}


@pytest.fixture
def console(tmp_path):
    from test_opsd import LiveDemo
    from test_ui_serve import Harness

    harness = Harness(tmp_path, source=LiveDemo())
    harness.app.ops = FakeOps()
    yield harness
    harness.close()


def test_the_net_routes_map_to_their_verbs(console):
    sid, csrf = console.login()
    cookie = f"azui_session={sid}"
    body = {"roles": SWAP, "plan": "0" * 64}
    for path, verb, sent in (("/api/ops/net-plan", "net.plan", {"roles": SWAP}),
                             ("/api/ops/net-apply", "net.apply", body),
                             ("/api/ops/net-confirm", "net.confirm", {}),
                             ("/api/ops/net-rollback", "net.rollback", {})):
        response = console.post(path, sent, token=csrf, cookie=cookie)
        assert response.status == 200, path
        assert console.app.ops.calls[-1][:2] == (verb, sent)
    assert console.request("GET", "/api/ops/net-state").status == 401
    response = console.request("GET", "/api/ops/net-state", headers=[("Cookie", cookie)])
    assert response.status == 200 and response.json()["code"] == "net_state_read"
    assert console.app.ops.calls[-1][:2] == ("net.state", {})
    assert console.post("/api/ops/net-state", {}, token=csrf, cookie=cookie).status == 404
    assert console.request("GET", "/api/ops/net-apply",
                           headers=[("Cookie", cookie)]).status == 404


def test_the_console_asks_an_old_session_to_log_in_before_apply_or_confirm(console):
    sid, csrf = console.login()
    cookie = f"azui_session={sid}"
    for _ in range(2):
        console.clock.advance(FRESH_LOGIN_S / 2 + 1)
        assert console.view(sid).status == 200
    for path in ("/api/ops/net-apply", "/api/ops/net-confirm"):
        response = console.post(path, {}, token=csrf, cookie=cookie)
        assert response.status == 403 and response.json()["code"] == "login_again", path
    assert console.app.ops.calls == []
    assert console.post("/api/ops/net-rollback", {}, token=csrf, cookie=cookie).status == 200
    assert console.app.ops.calls[-1][0] == "net.rollback"
