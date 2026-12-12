"""The console re-commissioning helper (ADR-0031 P1 and Q3, accepted 2026-12-12).

What this shows, in process and against fakes:

- the helper program takes exactly one argument, a step of a fixed list,
  and refuses every other argv and every request outside its shape;
- its unit is the second and last root unit, pinned whole, and any other
  root unit is still refused;
- the polkit rule lets `azops` start exactly the helper's instances and
  reboot through login1, and nothing else;
- the bus sessions can send only those calls;
- a full and a renewal run complete end to end through `az-opsd`'s verbs,
  the production `SystemdHelper` and the helper program, with the product's
  commissioning, activation and trust calls replaced by fakes;
- re-commissioning never starts the activation controller: one pass per
  boot stays the controller's own condition, and the run waits for it.

What none of this shows: polkit and systemd deciding on a host, the
product's verifiers accepting a real signature, or a reboot. Those are the
pilot's checks (docs/operations.md).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from azazel_nexus.audit import AuditLedger
from azazel_nexus_runtime import (
    hardening,
    ops_recommission,
    opsd,
    recommission_contract as contract,
    recommission_helper as helper,
    systemd_bus,
)
from azazel_nexus_runtime.hardening import ROOT_UNITS, ServiceProfile
from azazel_nexus_runtime.ops_recommission import Recommission
from azazel_nexus_runtime.ops_recommission_systemd import SystemdHelper

REPO = Path(__file__).resolve().parents[2]
RULE = REPO / "packaging" / "polkit-1" / "rules.d" / "49-azazel-recommission.rules"
OPS_RULE = REPO / "packaging" / "polkit-1" / "rules.d" / "50-azazel-opsd.rules"
UNIT_FILE = REPO / "packaging" / "systemd" / "azazel-recommission@.service"
HELPER_SOURCE = Path(helper.__file__).read_text(encoding="utf-8")
CONTEXT = {"session": "0123456789abcdef", "login_age_s": 30}
BOOT_A = "11111111-1111-4111-8111-111111111111"
BOOT_B = "22222222-2222-4222-8222-222222222222"
BOOT_C = "33333333-3333-4333-8333-333333333333"
ROLES = {"eth0": "internal", "eth1": "external", "wlan0": "internal"}
SIG = "cd" * 64


# -- argv and request -----------------------------------------------------------------


@pytest.mark.parametrize("argv", [
    [], ["shell"], ["draft", "proposal"], ["draft;id"], ["../draft"], ["DRAFT"],
    ["--help"], ["draft "], ["verify"], ["reboot_1"], [""],
])
def test_any_argv_but_one_fixed_step_is_refused(tmp_path, argv, capsys):
    class Untouchable(helper.Node):
        def operator(self):  # pragma: no cover - must not be reached
            raise AssertionError("reached the node")

    assert helper.main(argv, node=Untouchable(), request_path=str(tmp_path / "none"),
                       owner_uid=os.getuid()) == 2
    assert "refused: argv" in capsys.readouterr().err


def test_the_steps_are_the_contract_and_the_instance_pattern_is_anchored():
    assert contract.STEPS == ("draft", "proposal", "activation", "install", "knowledge",
                              "abandon")
    for step in contract.STEPS:
        assert contract.HELPER_INSTANCE.fullmatch(contract.helper_unit(step))
    for name in ("azazel-recommission@.service", "azazel-recommission@shell.service",
                 "azazel-recommission@draft.service.d", "azazel-activated.service",
                 "x-azazel-recommission@draft.service", "reboot.target"):
        assert not contract.HELPER_INSTANCE.fullmatch(name), name
    with pytest.raises(ValueError):
        contract.helper_unit("shell")


def _request(name, **overrides):
    step = name
    value = {"schema": contract.REQUEST_SCHEMA, "run_id": "00000000000000aa",
             "token": "00000000000000bb", "step": step, "mode": "full", "roles": None,
             "purpose": None, "payload_sha256": None, "signature": None}
    if step == "draft":
        value["roles"] = dict(ROLES)
    signed = {"proposal": "commissioning", "activation": "commissioning-proposal",
              "install": "activation"}.get(step)
    if signed:
        value.update(purpose=signed, payload_sha256="0" * 64, signature=SIG)
    value.update(overrides)
    return value


@pytest.mark.parametrize("step", contract.STEPS)
def test_each_step_accepts_exactly_its_request(step):
    assert helper.check_request(_request(step), step)["step"] == step


@pytest.mark.parametrize("step,overrides", [
    ("draft", {"command": "id"}),
    ("draft", {"step": "proposal"}),
    ("draft", {"roles": {"eth0": "/bin/sh"}}),
    ("draft", {"roles": {"../etc": "external"}}),
    ("draft", {"roles": {"eth0": "internal"}}),  # no external
    ("draft", {"roles": {"eth0": "external", "eth1": "external"}}),
    ("draft", {"mode": "renew"}),
    ("draft", {"purpose": "commissioning", "payload_sha256": "0" * 64, "signature": SIG}),
    ("proposal", {"signature": SIG.upper()}),
    ("proposal", {"signature": SIG[:-2]}),
    ("proposal", {"purpose": "activation"}),
    ("proposal", {"payload_sha256": "/etc/shadow"}),
    ("proposal", {"roles": dict(ROLES)}),
    ("install", {"signature": None}),
    ("knowledge", {"mode": "renew"}),
    ("abandon", {"signature": SIG}),
    ("install", {"run_id": "../../x"}),
    ("install", {"schema": "other/v1"}),
])
def test_a_request_outside_the_shape_is_refused(step, overrides):
    with pytest.raises(helper.HelperRefused):
        helper.check_request(_request(step, **overrides), step)


def test_the_request_file_must_be_azops_own_private_regular_file(tmp_path):
    path = tmp_path / "request.json"
    path.write_text(json.dumps(_request("abandon")), encoding="utf-8")
    os.chmod(path, 0o600)
    assert helper.read_request(str(path), os.getuid(), "abandon")["step"] == "abandon"
    with pytest.raises(helper.HelperRefused):
        helper.read_request(str(path), os.getuid() + 1, "abandon")
    os.chmod(path, 0o644)
    with pytest.raises(helper.HelperRefused):
        helper.read_request(str(path), os.getuid(), "abandon")
    os.chmod(path, 0o600)
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(helper.HelperRefused):
        helper.read_request(str(link), os.getuid(), "abandon")
    with pytest.raises(helper.HelperRefused):
        helper.read_request(str(path), os.getuid(), "draft")  # another step's request


def test_the_helper_runs_no_shell_no_program_and_holds_no_key():
    for word in ("subprocess", "os.system", "os.exec", "Popen", "pty", "shell=True",
                 "SigningKey", "nacl", "seed", "systemctl", "azazel-activated"):
        assert word not in HELPER_SOURCE, word


def test_console_roles_map_to_commissioning_roles_by_device_kind():
    assert helper.commissioning_roles(ROLES, lambda name: name.startswith("wlan")) == {
        "eth0": "protected_wired", "eth1": "wan", "wlan0": "protected_ap"}
    assert helper.commissioning_roles({"eth0": "external", "eth2": "unused"},
                                      lambda name: False) == {"eth0": "wan", "eth2": "skip"}


# -- the non-interactive commission input -----------------------------------------------


class _Row:
    def __init__(self, name):
        self.kernel_name = name


class _Proposal:
    commissionable = (_Row("eth1"), _Row("eth0"), _Row("wlan0"))


class _Observation:
    interfaces = platform = storage_devices = limitations = excluded_loopbacks = ()

    def commissioning_proposal(self):
        return _Proposal()


class _Addresses:
    def unchanged(self):
        return True


def test_commission_from_roles_answers_each_row_by_its_position(monkeypatch):
    from azazel_nexus_runtime import commission_cli
    from azazel_nexus.wizard import NO_PROTECTED_ETHERNET_PROMPT

    monkeypatch.setattr(commission_cli, "collect_hardware_observations",
                        lambda **kwargs: _Observation())
    seen = {}

    def library(args, *, out, ask, confirm, permanent_mac_reader, commissioning_proposal_reader):
        seen["args"] = args
        proposal = commissioning_proposal_reader()
        choices = ("skip", "wan", "protected_wired", "protected_ap")
        seen["answers"] = [ask(f"if-{n} (facts) -- which role?", choices)
                           for n in range(1, len(proposal.commissionable) + 1)]
        seen["no_wired"] = confirm(NO_PROTECTED_ETHERNET_PROMPT)
        seen["summary"] = confirm("summary")
        return 0

    roles = {"eth1": "wan", "wlan0": "protected_ap"}
    assert commission_cli.run_commission_from_roles(
        roles, operator="owner", at="2026-12-12T00:00:00Z", addresses=_Addresses(),
        library=library) == 0
    # By position in the proposal: if-1 is eth1, if-2 eth0 (no role: skip), if-3 wlan0.
    assert seen["answers"] == ["wan", "skip", "protected_ap"]
    assert seen["no_wired"] is True and seen["summary"] is True
    assert seen["args"][:4] == ["commission", "--gateway", "--operator", "owner"]
    assert seen["args"][-1] == "/etc/azazel/commissioning/commissioning-draft.json"


def test_commission_from_roles_refuses_an_interface_not_offered(monkeypatch, capsys):
    from azazel_nexus_runtime import commission_cli

    monkeypatch.setattr(commission_cli, "collect_hardware_observations",
                        lambda **kwargs: _Observation())

    def library(args, *, commissioning_proposal_reader, **kwargs):
        commissioning_proposal_reader()
        return 0

    assert commission_cli.run_commission_from_roles(
        {"eth1": "wan", "eth9": "protected_wired"}, operator="owner",
        at="2026-12-12T00:00:00Z", addresses=_Addresses(), library=library) == 1
    assert "Nothing was written" in capsys.readouterr().err


@pytest.mark.parametrize("value", [
    {"schema": "azazel-console-roles/v1", "roles": {}},
    {"schema": "azazel-console-roles/v1", "roles": {"eth0": "external"}},
    {"schema": "azazel-console-roles/v1", "roles": {"eth0": "wan", "eth1": "wan"}},
    {"schema": "azazel-console-roles/v1", "roles": {"eth0;id": "wan"}},
    {"schema": "azazel-console-roles/v1", "roles": {"eth0": "wan"}, "x": 1},
])
def test_console_roles_outside_the_shape_are_refused(value):
    from azazel_nexus_runtime import commission_cli

    with pytest.raises(commission_cli.ConsoleRolesRefused):
        commission_cli.check_console_roles(value)


def test_the_console_roles_flag_takes_no_path_and_no_other_option(capsys):
    from azazel_nexus_runtime import commission_cli

    for argv in (["commission", "--console-roles"],
                 ["commission", "--gateway", "--operator", "owner", "--console-roles", "/tmp/x"],
                 ["commission", "--gateway", "--operator", "owner", "--at", "x",
                  "--console-roles"]):
        assert commission_cli.main(argv) == 2


# -- the unit: the second and last root unit --------------------------------------------


def test_root_units_are_the_controller_and_the_helper_only():
    assert ROOT_UNITS == ("azazel-activated.service", "azazel-recommission@.service")
    assert [p.unit for p in hardening.ALL_PROFILES if p.account == "root"] == list(ROOT_UNITS)


def _helper_profile(**changes):
    (profile,) = hardening.RECOMMISSION_PROFILES
    values = {field: getattr(profile, field) for field in profile.__dataclass_fields__}
    values.update(changes)
    return ServiceProfile(**values)


def test_another_root_unit_is_still_refused():
    (ops,) = hardening.OPS_PROFILES
    with pytest.raises(ValueError, match="would run as root"):
        ServiceProfile(unit="azazel-other.service", executable="/usr/libexec/azazel/x",
                       account="root", description="x", documentation="x",
                       address_families=("AF_UNIX",), read_write_paths=())
    with pytest.raises(ValueError):
        _helper_profile(unit="azazel-recommission2@.service")


@pytest.mark.parametrize("changes", [
    {"executable": "/bin/sh -c %i"},
    {"executable": "/usr/libexec/azazel/az-recommission-step %i extra"},
    {"unit_type": "simple"},
    {"address_families": ("AF_UNIX", "AF_NETLINK", "AF_INET")},
    {"capability_bounding_set": hardening.RECOMMISSION_CAPABILITIES + ("CAP_SYS_ADMIN",)},
    {"capability_bounding_set": ("CAP_NET_ADMIN",)},
    {"supplementary_groups": ("azazel-operator",)},
    {"read_write_paths": ("/etc/azazel", "/var/lib/azazel", "/run/azazel-recommission",
                          "/run/azazel-activation")},
    {"read_write_paths": ("/etc/azazel", "/var/lib/azazel", "/run/azazel-recommission",
                          "/run/azazel-nexus-bootstrap")},
    {"wanted_by": ("multi-user.target",)},
    {"requires": ("azazel-activated.service",)},
    {"extra": (("ExecStartPre", "/bin/true"),)},
    {"extra": (("ExecStop", "/bin/true"),)},
])
def test_the_helper_profile_is_pinned_whole(changes):
    with pytest.raises(ValueError):
        _helper_profile(**changes)


def test_the_rendered_unit_runs_one_fixed_program_with_the_instance_only():
    text = UNIT_FILE.read_text(encoding="utf-8")
    assert text == hardening.render_unit(hardening.RECOMMISSION_PROFILES[0])
    exec_lines = [line for line in text.splitlines() if line.startswith("Exec")]
    assert exec_lines == ["ExecStart=/usr/libexec/azazel/az-recommission-step %i"]
    assert "[Install]" not in text and "User=root" in text and "Type=oneshot" in text
    assert "RestrictAddressFamilies=AF_UNIX AF_NETLINK" in text
    assert "CAP_SYS_ADMIN" not in text and "CAP_NET_ADMIN" not in text
    assert "/run/azazel-activation" not in text and "/run/azazel-nexus-bootstrap" not in text
    assert "/etc/systemd" not in text


def test_the_installer_installs_the_unit_rule_and_program():
    installer = (REPO / "packaging" / "install.sh").read_text(encoding="utf-8")
    assert 'install -m 0644 "$HERE"/systemd/azazel-recommission@.service "$UNIT_DIR"' in installer
    assert ('install -m 0644 "$HERE"/polkit-1/rules.d/49-azazel-recommission.rules '
            '"${DESTDIR:-}/usr/share/polkit-1/rules.d/49-azazel-recommission.rules"') in installer
    assert " az-recommission-step " in installer
    pyproject = (REPO / "runtime" / "pyproject.toml").read_text(encoding="utf-8")
    assert 'az-recommission-step = "azazel_nexus_runtime.recommission_helper:main"' in pyproject
    tmpfiles = (REPO / "packaging" / "tmpfiles.d" / "azazel-nexus-bootstrap.conf").read_text()
    assert "d /run/azazel-recommission 2750 root azops - -\n" in tmpfiles


# -- polkit ------------------------------------------------------------------------------


def test_the_rule_lists_exactly_the_helper_instances_and_two_login1_actions():
    text = RULE.read_text(encoding="utf-8")
    listed = re.findall(r'"(azazel-recommission@[a-z]+\.service)"', text)
    assert listed == [contract.helper_unit(step) for step in contract.STEPS]
    assert re.findall(r'"(org\.freedesktop\.[a-z0-9.-]+)"', text) == [
        "org.freedesktop.systemd1.manage-units", "org.freedesktop.login1.reboot",
        "org.freedesktop.login1.reboot-multiple-sessions"]
    assert text.count("polkit.Result.YES") == 2
    assert 'action.lookup("verb") === "start"' in text
    for word in ("ignore-inhibit", "power-off", "halt", "suspend", "restart", "stop"):
        assert word not in text.split("polkit.addRule", 1)[1], word
    # Ordered before the restart rule, which answers NO to every other unit
    # action of azops.
    assert RULE.name < OPS_RULE.name


_POLKIT_HARNESS = r"""
const fs = require("fs");
const rules = [];
global.polkit = { Result: { YES: "yes", NO: "no", NOT_HANDLED: null },
                  addRule: (f) => rules.push(f) };
for (const path of process.argv.slice(2)) { eval(fs.readFileSync(path, "utf8")); }
const cases = JSON.parse(fs.readFileSync(0, "utf8"));
const out = cases.map(([user, id, details]) => {
  const action = { id, lookup: (k) => details[k] };
  for (const rule of rules) { const r = rule(action, { user }); if (r !== null) { return r; } }
  return "default";
});
console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_rules_decide_as_intended_for_azops_and_nobody_else(tmp_path):
    harness = tmp_path / "polkit.js"
    harness.write_text(_POLKIT_HARNESS, encoding="utf-8")
    units = "org.freedesktop.systemd1.manage-units"
    cases = [
        (["azops", units, {"verb": "start", "unit": contract.helper_unit(s)}], "yes")
        for s in contract.STEPS
    ] + [
        (["azops", units, {"verb": "stop", "unit": contract.helper_unit("draft")}], "no"),
        (["azops", units, {"verb": "restart", "unit": contract.helper_unit("draft")}], "no"),
        (["azops", units, {"verb": "start", "unit": "azazel-recommission@shell.service"}], "no"),
        (["azops", units, {"verb": "start", "unit": "azazel-activated.service"}], "no"),
        (["azops", units, {"verb": "start", "unit": "reboot.target"}], "no"),
        (["azops", units, {"verb": "restart", "unit": "azazel-edge-intaked.service"}], "yes"),
        (["azops", "org.freedesktop.login1.reboot", {}], "yes"),
        (["azops", "org.freedesktop.login1.reboot-multiple-sessions", {}], "yes"),
        (["azops", "org.freedesktop.login1.reboot-ignore-inhibit", {}], "default"),
        (["azops", "org.freedesktop.login1.power-off", {}], "default"),
        (["azops", "org.freedesktop.systemd1.manage-unit-files", {}], "default"),
        (["azui", units, {"verb": "start", "unit": contract.helper_unit("draft")}], "default"),
        (["azui", "org.freedesktop.login1.reboot", {}], "default"),
        (["root", units, {"verb": "start", "unit": contract.helper_unit("install")}], "default"),
    ]
    out = subprocess.run(["node", str(harness), str(RULE), str(OPS_RULE)],
                         input=json.dumps([c for c, _ in cases]), capture_output=True,
                         text=True, check=True, timeout=30)
    assert json.loads(out.stdout) == [want for _, want in cases]


# -- the bus calls ------------------------------------------------------------------------


class _Session:
    def __init__(self):
        self.calls = []
        self.closed = False

    def _exchange(self, interface, member, signature, body, **kwargs):
        self.calls.append((interface, member, signature, list(body)))
        return systemd_bus._Reply("o", ["/org/freedesktop/systemd1/job/7"])

    def close(self):
        self.closed = True


def test_the_starter_starts_only_a_helper_instance():
    session = _Session()
    start = systemd_bus.HelperStarter(lambda: session)
    assert start("azazel-activated.service") == "unit_not_allowed"
    assert start("azazel-recommission@shell.service") == "unit_not_allowed"
    assert session.calls == []
    assert start(contract.helper_unit("draft")) == "start_requested"
    assert session.calls == [(systemd_bus.MANAGER_INTERFACE, "StartUnit", "ss",
                              ["azazel-recommission@draft.service", "replace"])]


@pytest.mark.parametrize("member,signature,body", [
    ("StopUnit", "ss", ["azazel-recommission@draft.service", "replace"]),
    ("RestartUnit", "ss", ["azazel-recommission@draft.service", "replace"]),
    ("StartUnit", "ss", ["azazel-activated.service", "replace"]),
    ("StartUnit", "ss", ["reboot.target", "replace-irreversibly"]),
    ("StartUnit", "ss", ["azazel-recommission@draft.service", "replace-irreversibly"]),
    ("MaskUnitFiles", "asbb", [["azazel-recommission@draft.service"], True, True]),
])
def test_the_helper_session_refuses_every_other_call(member, signature, body):
    session = object.__new__(systemd_bus._HelperStartSession)
    with pytest.raises(systemd_bus.UnitOperationFailed):
        systemd_bus._HelperStartSession._exchange(
            session, systemd_bus.MANAGER_INTERFACE, member, signature, body)


def test_the_rebooter_sends_one_fixed_login1_call():
    import asyncio

    sent = []

    class Message:
        def __init__(self, **kwargs):
            sent.append(kwargs)

    class Bus:
        async def call(self, message):
            class Reply:
                message_type = "return"
            return Reply()

    class Types:
        METHOD_RETURN = "return"

    loop = asyncio.new_event_loop()
    session = _Session()
    session._message_factory, session._bus, session._loop = Message, Bus(), loop
    session._message_type = Types
    try:
        assert systemd_bus.Login1Rebooter(lambda: session)() == "reboot_requested"
    finally:
        loop.close()
    assert sent == [{"destination": "org.freedesktop.login1", "path": "/org/freedesktop/login1",
                     "interface": "org.freedesktop.login1.Manager", "member": "Reboot",
                     "signature": "b", "body": [False]}]
    assert session.closed

    def unreachable():
        raise OSError("no bus")

    assert systemd_bus.Login1Rebooter(unreachable)() == "bus_unavailable"


# -- end to end with fakes: opsd -> SystemdHelper -> the helper program -----------------


class FakeNode(helper.Node):
    """The product's commissioning, activation and trust calls, faked; files real."""

    def __init__(self, root: Path):
        self.root = root
        self.commissioning_dir = root / "etc/azazel/commissioning"
        self.output_dir = root / "run/azazel-recommission"
        self.mio_profile_signature = root / "etc/azazel/mio-profile/commissioning-proposal.sig"
        self.lite_trust = root / "var/lib/azazel/lite-trust"
        self.lite_trust_archive_parent = root / "var/lib/azazel"
        for path in (self.commissioning_dir, self.output_dir, self.mio_profile_signature.parent,
                     self.lite_trust):
            path.mkdir(parents=True, exist_ok=True)
        self.calls = []
        self.good_signature = bytes.fromhex(SIG)
        self.generation = 0

    def wireless(self, name):
        return name.startswith("wlan")

    def operator(self):
        return "owner"

    def azcommission_gid(self):
        return os.getgid()

    def commission(self, roles, operator):
        self.calls.append(("commission", dict(roles), operator))
        (self.commissioning_dir / "commissioning-draft.json").write_text(
            json.dumps({"draft": roles, "n": len(self.calls)}))
        return 0

    def _signed(self, name):
        return (self.commissioning_dir / name).read_bytes() == self.good_signature

    def commission_review(self, operator):
        self.calls.append(("commission_review", operator))
        return 0 if self._signed("commissioning-draft.sig") else 1

    def proposal_export(self, operator, ceiling):
        self.calls.append(("proposal_export", operator, ceiling))
        (self.commissioning_dir / "commissioning-proposal.json").write_text(
            json.dumps({"proposal": True, "mio_profile": ceiling}))
        return 0

    def proposal_review(self, operator):
        self.calls.append(("proposal_review", operator))
        if not self._signed("commissioning-proposal.sig"):
            return 1
        self.mio_profile_signature.write_bytes(self.good_signature)
        return 0

    def generation_publish(self):
        self.generation += 1
        self.calls.append(("generation_publish",))
        return 0

    def activation_request(self, operator, run_id, out_path):
        self.calls.append(("activation_request", operator))
        out_path.write_text(json.dumps({"approval": run_id, "generation": self.generation}))
        os.chmod(out_path, 0o600)
        return 0

    def activation_install(self, payload, signature, sha256):
        self.calls.append(("activation_install", sha256))
        assert hashlib.sha256(payload.read_bytes()).hexdigest() == sha256
        return 0 if signature.read_bytes() == self.good_signature else 1

    def evidence_digest(self):
        return "sha256:" + "e" * 64

    def trust_enroll(self):
        request = json.loads((self.commissioning_dir / "lite-enrollment.json").read_text())
        self.calls.append(("trust_enroll", request["commissioning_digest"]))
        return 0


class Machine:
    def __init__(self):
        self.boot = BOOT_A
        self.passes = {BOOT_A: {"granted": ["azazel-edge-intaked.service"], "withheld": [],
                                "failed_health_checks": [], "missing_producers": []}}
        self.reboots = []
        self.controller_starts = 0

    def reboot(self):
        self.reboots.append(self.boot)
        return "reboot_requested"

    def next_boot(self, boot):
        # One activation pass per boot: the controller's own condition. A
        # new boot gets exactly one summary, written by that boot's pass.
        self.boot = boot
        self.passes[boot] = {"granted": ["azazel-edge-intaked.service"], "withheld": [],
                             "failed_health_checks": [], "missing_producers": []}


def _e2e(tmp_path):
    node = FakeNode(tmp_path / "node")
    machine = Machine()
    state_dir = tmp_path / "ops"
    state_dir.mkdir()
    request_path = state_dir / "recommission-request.json"
    started = []

    def start(unit):
        # systemd starting the oneshot: the program with the instance name only.
        started.append(unit)
        assert contract.HELPER_INSTANCE.fullmatch(unit)
        step = unit.split("@", 1)[1].split(".", 1)[0]
        helper.main([step], node=node, request_path=str(request_path), owner_uid=os.getuid())
        return "start_requested"

    ledger = AuditLedger(tmp_path / "ops.jsonl", private=True)
    production = SystemdHelper(start=start, request_path=str(request_path),
                               output_dir=str(node.output_dir), sleep=lambda s: None,
                               owner_uid=os.getuid())
    run = Recommission(
        ledger_events=lambda: [e.event for e in ledger], helper=production,
        state_path=str(state_dir / "recommission.json"),
        boot_id=lambda: machine.boot, activation_pass=lambda boot: machine.passes.get(boot),
        reboot=machine.reboot, clock=lambda: 1_800_000_000.0, run_id=lambda: "00000000000000aa")
    ids = iter(f"{n:016x}" for n in range(1, 10_000))
    service = opsd.OpsService(ledger=ledger, verbs={v.name: v for v in opsd.recommission_verbs(run)},
                              clock=lambda: 1_800_000_000.0, request_id=lambda: next(ids),
                              tickers=(run.tick,))
    return service, ledger, node, machine, started


def _ask(service, verb, arguments=None):
    return service.handle({"verb": verb, "arguments": arguments or {}, "context": CONTEXT})


def _state(service):
    return _ask(service, "recommission.state")["data"]


def _press_and_wait(service, stage, signature=None):
    arguments = {"stage": stage}
    if signature is not None:
        arguments.update(signature=signature,
                         payload_sha256=_state(service)["run"]["awaiting"]["sha256"])
    answer = _ask(service, "recommission.next", arguments)
    if answer["code"] == "recommission_step_started":
        service.tick()  # the oneshot has answered; tick picks it up
    return _state(service)["run"]


def _download_and_check(service, purpose):
    import base64

    answer = _ask(service, "recommission.payload")
    assert answer["code"] == "recommission_payload_ready"
    data = base64.b64decode(answer["data"]["payload_base64"])
    assert answer["data"]["purpose"] == purpose
    assert hashlib.sha256(data).hexdigest() == answer["data"]["payload_sha256"]
    return data


def _confirm_roles(ledger):
    ledger.append({"schema": "azazel-ops/v1", "event_type": "ops.result",
                   "at": "2026-12-12T01:00:00Z", "request_id": "c0ffee0000000001",
                   "verb": "net.confirm", "result": "net_confirmed", "exit_status": "ok",
                   "detail": {"apply_request_id": "x", "roles": ROLES}})


def test_a_full_run_completes_end_to_end(tmp_path):
    service, ledger, node, machine, started = _e2e(tmp_path)
    cm = node.commissioning_dir
    # The commissioning in place before the run, which the draft moves aside.
    for name in ("commissioning-draft.json", "commissioning-draft.sig",
                 "commissioning-proposal.json", "commissioning-proposal.sig",
                 "lite-enrollment.json"):
        (cm / name).write_text(json.dumps({"previous": name, "commissioning_digest": "old"}))
    (cm / "commissioning-proposal.json").write_text(json.dumps({"mio_profile": "LITE"}))
    node.mio_profile_signature.write_bytes(b"old")
    (node.lite_trust / "generation-1").write_text("old trust")
    _confirm_roles(ledger)

    assert _ask(service, "recommission.start", {"mode": "full"})["code"] == \
        "recommission_step_started"
    service.tick()
    run = _state(service)["run"]
    assert run["current"] == "proposal" and run["awaiting"]["purpose"] == "commissioning"
    assert node.calls[0] == ("commission", {"eth0": "protected_wired", "eth1": "wan",
                                            "wlan0": "protected_ap"}, "owner")
    archive = cm / "archive-00000000000000aa" / "previous"
    assert (archive / "commissioning-proposal.sig").exists()
    assert (archive / "mio-profile" / "commissioning-proposal.sig").read_bytes() == b"old"
    assert _download_and_check(service, "commissioning") == \
        (cm / "commissioning-draft.json").read_bytes()

    # A signature that does not verify changes nothing and leaves the stage.
    run = _press_and_wait(service, "proposal", signature="ee" * 64)
    assert run["current"] == "proposal" and run["last"]["code"] == "recommission_signature_refused"
    assert not (cm / "commissioning-draft.sig").exists()

    run = _press_and_wait(service, "proposal", signature=SIG)
    assert run["current"] == "activation" and run["awaiting"]["purpose"] == "commissioning-proposal"
    assert ("proposal_export", "owner", "LITE") in node.calls  # the previous ceiling
    _download_and_check(service, "commissioning-proposal")

    run = _press_and_wait(service, "activation", signature=SIG)
    assert run["current"] == "install" and run["awaiting"]["purpose"] == "activation"
    assert node.mio_profile_signature.read_bytes() == bytes.fromhex(SIG)
    _download_and_check(service, "activation")

    run = _press_and_wait(service, "install", signature=SIG)
    assert run["current"] == "reboot_1" and run["cancellable"] is False
    assert not (node.output_dir / "activation.sig").exists()  # the signature is not kept

    # Reboot 1: asked for once from tick, after the press is recorded.
    assert _ask(service, "recommission.next", {"stage": "reboot_1"})["code"] == \
        "recommission_reboot_soon"
    assert machine.reboots == []
    service.tick()
    assert machine.reboots == [BOOT_A]
    machine.next_boot(BOOT_B)
    service.tick()
    assert _state(service)["run"]["current"] == "reboot_2"
    assert _ask(service, "recommission.next", {"stage": "reboot_2"})["code"] == \
        "recommission_reboot_soon"
    service.tick()
    machine.next_boot(BOOT_C)
    service.tick()
    assert machine.reboots == [BOOT_A, BOOT_B]

    run = _press_and_wait(service, "knowledge")
    assert run["current"] == "verify"
    assert ("trust_enroll", "sha256:" + "e" * 64) in node.calls
    kept = tmp_path / "node/var/lib/azazel/lite-trust.previous-00000000000000aa/generation-1"
    assert kept.read_text() == "old trust"  # moved aside, not deleted

    assert _ask(service, "recommission.next", {"stage": "verify"})["code"] == "recommission_done"
    state = _state(service)
    assert state["run"]["status"] == "done" and state["needed"] is False
    assert started == [contract.helper_unit(s) for s in (
        "draft", "proposal", "proposal", "activation", "install", "knowledge")]
    assert "azazel-activated.service" not in started

    # The ledger: every request has its result; no signature, only its digest.
    text = (tmp_path / "ops.jsonl").read_text(encoding="utf-8")
    assert SIG not in text and hashlib.sha256(bytes.fromhex(SIG)).hexdigest() in text
    events = [e.event for e in ledger]
    results = {e["request_id"] for e in events if e["event_type"] == "ops.result"}
    assert all(e["request_id"] in results for e in events if e["event_type"] == "ops.request")


def test_a_renewal_completes_end_to_end(tmp_path):
    service, ledger, node, machine, started = _e2e(tmp_path)
    assert _ask(service, "recommission.start", {"mode": "renew"})["code"] == \
        "recommission_step_started"
    service.tick()
    assert _state(service)["run"]["awaiting"]["purpose"] == "activation"
    assert ("generation_publish",) in node.calls
    assert not any(c[0] == "commission" for c in node.calls)
    _download_and_check(service, "activation")
    assert _press_and_wait(service, "install", signature=SIG)["current"] == "reboot_1"
    for stage, boot in (("reboot_1", BOOT_B), ("reboot_2", BOOT_C)):
        _ask(service, "recommission.next", {"stage": stage})
        service.tick()
        machine.next_boot(boot)
        service.tick()
    assert _ask(service, "recommission.next", {"stage": "verify"})["code"] == "recommission_done"
    assert started == [contract.helper_unit("activation"), contract.helper_unit("install")]


def test_cancel_puts_the_previous_commissioning_back(tmp_path):
    service, ledger, node, machine, started = _e2e(tmp_path)
    cm = node.commissioning_dir
    (cm / "commissioning-proposal.json").write_text("previous proposal")
    (cm / "commissioning-proposal.sig").write_bytes(b"previous sig")
    node.mio_profile_signature.write_bytes(b"previous sig")
    _confirm_roles(ledger)
    _ask(service, "recommission.start", {"mode": "full"})
    service.tick()
    assert not (cm / "commissioning-proposal.json").exists()
    assert _ask(service, "recommission.cancel")["code"] == "recommission_cancelled"
    assert (cm / "commissioning-proposal.json").read_text() == "previous proposal"
    assert node.mio_profile_signature.read_bytes() == b"previous sig"
    abandoned = cm / "archive-00000000000000aa" / "abandoned-1" / "commissioning-draft.json"
    assert abandoned.exists()  # what the run made is kept, not deleted
    assert not (node.output_dir / contract.PAYLOAD_FILES["commissioning"]).exists()


def test_an_answer_to_another_request_is_not_taken(tmp_path):
    service, ledger, node, machine, started = _e2e(tmp_path)
    _confirm_roles(ledger)
    _ask(service, "recommission.start", {"mode": "full"})
    result = node.output_dir / "result-draft.json"
    value = json.loads(result.read_text())
    value["token"] = "ffffffffffffffff"
    result.write_text(json.dumps(value))
    service.tick()
    assert _state(service)["run"]["working"] is True


# -- one activation pass per boot ------------------------------------------------------------


def test_one_pass_per_boot_stays_the_controllers_own_condition():
    (controller,) = [p for p in hardening.PROFILES if p.unit == "azazel-activated.service"]
    assert ("ConditionPathExists", "!/run/azazel-nexus-bootstrap/controller-used") in \
        controller.conditions
    (profile,) = hardening.RECOMMISSION_PROFILES
    # The helper cannot clear the once-claim or the grant markers, and
    # nothing in the run starts the controller: the run waits for this
    # boot's pass instead (test_a_full_run_completes_end_to_end).
    writable = profile.read_write_paths + profile.optional_read_write_paths
    assert "/run/azazel-nexus-bootstrap" not in writable
    assert "/run/azazel-activation" not in writable
    sources = HELPER_SOURCE + Path(ops_recommission.__file__).read_text(encoding="utf-8")
    assert "azazel-activated" not in sources and "controller-used" not in sources


def test_a_refused_request_is_answered_so_the_console_does_not_wait(tmp_path):
    service, ledger, node, machine, started = _e2e(tmp_path)
    _confirm_roles(ledger)
    # roles the helper refuses (two uplinks): the run sees a refusal at once.
    ledger.append({"schema": "azazel-ops/v1", "event_type": "ops.result",
                   "at": "2026-12-12T02:00:00Z", "request_id": "c0ffee0000000002",
                   "verb": "net.confirm", "result": "net_confirmed", "exit_status": "ok",
                   "detail": {"apply_request_id": "y",
                              "roles": {"eth0": "external", "eth1": "external"}}})
    assert _ask(service, "recommission.start", {"mode": "full"})["code"] == \
        "recommission_step_started"
    service.tick()
    run = _state(service)["run"]
    assert run["working"] is False and run["current"] == "draft"
    assert run["last"]["code"] == "recommission_step_failed"
    assert node.calls == []  # nothing ran
