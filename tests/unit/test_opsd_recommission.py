"""Re-commissioning through the operations service (ADR-0028 D6 b, ADR-0031 accepted).

In-process evidence only: the stages and their state file, the binding of a
pasted signature to the SHA-256 the operator saw, a helper that answers at
once or later (`started`, then `tick`), the reboot asked for from `tick`,
the resume after a reboot from this boot's activation pass summary, the
ledger records, and a run without a helper (every root step refused).

What none of this shows: a root step on a host (tests/unit/test_recommission_helper.py
runs the helper program against fakes), that a signature verifies (the
product's verifiers decide that), or a reboot on a real host.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

import pytest

from azazel_nexus.audit import AuditLedger
from azazel_nexus_runtime import ops_contract, ops_recommission, opsd
from azazel_nexus_runtime.ops_recommission import HelperAnswer, Recommission

CONTEXT = {"session": "0123456789abcdef", "login_age_s": 30}
OLD = {"session": "0123456789abcdef", "login_age_s": ops_contract.FRESH_LOGIN_S + 1}
BOOT_A = "11111111-1111-4111-8111-111111111111"
BOOT_B = "22222222-2222-4222-8222-222222222222"
BOOT_C = "33333333-3333-4333-8333-333333333333"
ROLES = {"eth0": "internal", "eth1": "external", "wlan0": "internal"}
SIG = "ab" * 64
SOURCE = Path(ops_recommission.__file__).read_text(encoding="utf-8")


class FakeHelper:
    """Stands in for the root helper (ADR-0031 P1); records what it was asked."""

    available = True

    def __init__(self):
        self.calls = []
        self.payloads = {}
        self.answer = None

    def step(self, name, inputs):
        self.calls.append((name, dict(inputs)))
        if self.answer is not None:
            return self.answer
        purpose = ops_recommission.PURPOSE_FOR_STAGE.get(name)
        if purpose is None:
            return HelperAnswer("done")
        data = json.dumps({"purpose": purpose, "n": len(self.calls)}).encode()
        self.payloads[purpose] = data
        return HelperAnswer("done", {"purpose": purpose, "sha256": hashlib.sha256(data).hexdigest(),
                                     "size": len(data)})

    def payload(self, purpose):
        return self.payloads.get(purpose)


class Node:
    def __init__(self):
        self.boot = BOOT_A
        self.passes = {BOOT_A: {"granted": ["azazel-edge-intaked.service"], "withheld": [],
                                "failed_health_checks": [], "missing_producers": []}}
        self.net_pending = False
        self.reboots = 0

    def reboot(self):
        self.reboots += 1
        return "reboot_requested"


def _setup(tmp_path, helper=None, automatic_reboot=False):
    ledger = AuditLedger(tmp_path / "ops.jsonl", private=True)
    node = Node()
    helper = helper if helper is not None else FakeHelper()
    run = Recommission(
        ledger_events=lambda: [entry.event for entry in ledger], helper=helper,
        state_path=str(tmp_path / "recommission.json"), net_pending=lambda: node.net_pending,
        boot_id=lambda: node.boot, activation_pass=lambda boot: node.passes.get(boot),
        reboot=node.reboot if automatic_reboot else None, clock=lambda: 1_800_000_000.0, run_id=lambda: "00000000000000aa")
    ids = iter(f"{n:016x}" for n in range(1, 1000))
    service = opsd.OpsService(ledger=ledger,
                              verbs={v.name: v for v in opsd.recommission_verbs(run)},
                              clock=lambda: 1_800_000_000.0, request_id=lambda: next(ids),
                              tickers=(run.tick,))
    return service, ledger, run, helper, node


def _ask(service, verb, arguments=None, context=CONTEXT):
    return service.handle({"verb": verb, "arguments": arguments or {}, "context": context})


def _events(ledger):
    return [entry.event for entry in ledger]


def _confirm_roles(ledger, at="2026-12-12T01:00:00Z", roles=ROLES):
    ledger.append({"schema": "azazel-ops/v1", "event_type": "ops.result", "at": at,
                   "request_id": "c0ffee0000000001", "verb": "net.confirm",
                   "result": "net_confirmed", "exit_status": "ok",
                   "detail": {"apply_request_id": "x", "roles": roles}})


def _state(service):
    return _ask(service, "recommission.state")["data"]


def _sign(service, stage):
    awaiting = _state(service)["run"]["awaiting"]
    return _ask(service, "recommission.next", {"stage": stage, "signature": SIG,
                                               "payload_sha256": awaiting["sha256"]})


# -- the contract ------------------------------------------------------------------


def test_contract_names_the_verbs_routes_and_freshness():
    verbs = {name: fresh for name, fresh in ops_contract.VERBS.items()
             if name.startswith("recommission.")}
    # Only the stages that change the node need a fresh login (D4); calling
    # the run off, reading it and downloading the payload do not.
    assert verbs == {"recommission.state": False, "recommission.start": True,
                     "recommission.next": True, "recommission.payload": False,
                     "recommission.cancel": False}
    assert ops_contract.UI_GET_ROUTES["/api/ops/recommission-state"] == "recommission.state"
    assert {v for v in ops_contract.UI_ROUTES.values() if v.startswith("recommission.")} == {
        "recommission.start", "recommission.next", "recommission.payload", "recommission.cancel"}
    assert set(ops_contract.RECOMMISSION_STAGES_JA) == set(ops_recommission.STAGES)


def test_every_code_the_module_answers_has_one_sentence():
    codes = set(re.findall(r'"(recommission_[a-z_]+)"', SOURCE)) - {"recommission_stages"}
    codes |= {"net_pending", "request_refused"}
    assert codes <= set(ops_contract.RESULT_SENTENCES_JA)
    for code in codes:
        sentence = ops_contract.RESULT_SENTENCES_JA[code]
        assert sentence.endswith("。") and sentence.count("。") == 1, code


def test_no_signing_key_no_root_and_no_command_in_the_module():
    # ADR-0031: the node holds no key; this module runs nothing itself.
    for word in ("subprocess", "os.system", "seed", "SigningKey", "nacl", "openssl",
                 "systemctl", "pty"):
        assert word not in SOURCE, word


# -- production: no helper ------------------------------------------------------------


def test_production_has_no_helper_and_refuses_every_root_step(tmp_path):
    ledger = AuditLedger(tmp_path / "ops.jsonl", private=True)
    run = Recommission(ledger_events=lambda: [e.event for e in ledger],
                       state_path=str(tmp_path / "recommission.json"))
    assert isinstance(run.helper, ops_recommission.AbsentHelper)
    _confirm_roles(ledger)
    service = opsd.OpsService(ledger=ledger, verbs={v.name: v for v in opsd.recommission_verbs(run)})
    state = _state(service)
    assert state["helper"] == "absent" and state["needed"] is True and state["run"] is None
    for mode in ("full", "renew"):
        assert _ask(service, "recommission.start", {"mode": mode})["code"] == "recommission_helper_absent"
    assert not (tmp_path / "recommission.json").exists()
    results = [e for e in _events(ledger) if e["event_type"] == "ops.result"
               and e["verb"] == "recommission.start"]
    assert [r["exit_status"] for r in results] == ["refused", "refused"]


def test_production_table_carries_the_verbs(tmp_path):
    ledger = AuditLedger(tmp_path / "ops.jsonl", private=True)
    verbs = opsd.production_verbs(ledger)
    assert set(verbs) == set(ops_contract.VERBS)
    assert verbs["recommission.payload"].withhold_unrecorded is True
    assert verbs["recommission.state"].recorded is False


# -- what changed ----------------------------------------------------------------------


def test_needed_follows_roles_confirmed_after_the_last_finished_run(tmp_path):
    service, ledger, run, _, _ = _setup(tmp_path)
    assert _state(service)["needed"] is False
    _confirm_roles(ledger, at="2026-12-12T01:00:00Z")
    state = _state(service)
    assert state["needed"] is True and state["confirmed_roles"] == ROLES
    ledger.append({"schema": "azazel-ops/v1", "event_type": "ops.result",
                   "at": "2026-12-12T02:00:00Z", "request_id": "r", "verb": "recommission.next",
                   "result": "recommission_done", "exit_status": "ok"})
    assert _state(service)["needed"] is False
    _confirm_roles(ledger, at="2026-12-12T03:00:00Z", roles={"eth0": "external"})
    assert _state(service)["confirmed_roles"] == {"eth0": "external"}


# -- a full run with a stand-in helper --------------------------------------------------


def test_a_full_run_through_every_stage(tmp_path):
    service, ledger, run, helper, node = _setup(tmp_path)
    _confirm_roles(ledger)
    assert _ask(service, "recommission.start", {"mode": "full"}, OLD)["code"] == "login_again"
    answer = _ask(service, "recommission.start", {"mode": "full"})
    assert answer["code"] == "recommission_sign_needed"
    # The draft is written from the roles the operator confirmed, and nothing else.
    assert helper.calls == [("draft", {"roles": ROLES})]
    state = _state(service)
    assert state["run"]["current"] == "proposal"
    assert state["run"]["awaiting"]["purpose"] == "commissioning"
    assert _ask(service, "recommission.start", {"mode": "full"})["code"] == "recommission_running"

    # The payload, for signing off the node: the bytes the helper holds, checked.
    payload = _ask(service, "recommission.payload")
    assert payload["code"] == "recommission_payload_ready"
    raw = base64.b64decode(payload["data"]["payload_base64"])
    assert hashlib.sha256(raw).hexdigest() == state["run"]["awaiting"]["sha256"]
    assert raw == helper.payloads["commissioning"]

    # A stage that needs a signature refuses without one, or for another payload.
    assert _ask(service, "recommission.next", {"stage": "proposal"})["code"] == \
        "recommission_signature_missing"
    assert _ask(service, "recommission.next", {"stage": "proposal", "signature": SIG,
                                               "payload_sha256": "0" * 64})["code"] == \
        "recommission_payload_changed"
    assert _ask(service, "recommission.next", {"stage": "install"})["code"] == \
        "recommission_stage_changed"
    assert len(helper.calls) == 1
    assert _sign(service, "proposal")["code"] == "recommission_sign_needed"
    assert helper.calls[-1] == ("proposal", {
        "purpose": "commissioning", "payload_sha256": state["run"]["awaiting"]["sha256"],
        "signature": SIG})
    assert _sign(service, "activation")["code"] == "recommission_sign_needed"
    assert _state(service)["run"]["cancellable"] is True
    assert _sign(service, "install")["code"] == "recommission_stage_done"
    state = _state(service)
    assert state["run"]["current"] == "reboot_1" and state["run"]["awaiting"] is None
    assert state["run"]["cancellable"] is False

    # Reboot 1: only after this boot's pass has run.
    node.passes.pop(BOOT_A)
    assert _ask(service, "recommission.next", {"stage": "reboot_1"})["code"] == \
        "recommission_pass_running"
    node.passes[BOOT_A] = {"granted": [], "withheld": [], "failed_health_checks": None,
                           "missing_producers": []}
    assert _ask(service, "recommission.next", {"stage": "reboot_1"})["code"] == \
        "recommission_reboot_by_hand"
    assert node.reboots == 0  # by hand: nothing asks login1
    assert _state(service)["run"]["waiting_for_boot"] is True
    assert _ask(service, "recommission.next", {"stage": "reboot_1"})["code"] == \
        "recommission_reboot_by_hand"
    service.tick()  # same boot: nothing
    assert _state(service)["run"]["current"] == "reboot_1"
    node.boot = BOOT_B
    service.tick()  # new boot, its pass not yet: nothing
    assert _state(service)["run"]["current"] == "reboot_1"
    node.passes[BOOT_B] = {"granted": [], "withheld": [], "failed_health_checks": None,
                           "missing_producers": []}
    service.tick()
    assert _state(service)["run"]["current"] == "reboot_2"
    resumed = [e for e in _events(ledger) if e["verb"] == "recommission.next"][-2:]
    assert resumed[0]["event_type"] == "ops.request" and resumed[0]["session"] is None
    assert resumed[0]["arguments"] == {"stage": "reboot_1", "reason": "boot"}
    assert resumed[1]["result"] == "recommission_stage_done"

    assert _ask(service, "recommission.next", {"stage": "reboot_2"})["code"] == \
        "recommission_reboot_by_hand"
    node.boot = BOOT_C
    node.passes[BOOT_C] = {"granted": ["azazel-edge-intaked.service"],
                           "withheld": [{"unit": "azazel-mio-entryd.service", "reason": "x"}],
                           "failed_health_checks": [], "missing_producers": []}
    service.tick()
    assert _ask(service, "recommission.next", {"stage": "knowledge"})["code"] == \
        "recommission_stage_done"
    assert helper.calls[-1] == ("knowledge", {})
    done = _ask(service, "recommission.next", {"stage": "verify"})
    assert done["code"] == "recommission_done_withheld"
    state = _state(service)
    assert state["run"]["status"] == "done" and state["needed"] is False
    assert state["run"]["result"]["withheld"] == [
        {"unit": "azazel-mio-entryd.service", "reason": "x"}]
    assert _ask(service, "recommission.next", {"stage": "verify"})["code"] == \
        "recommission_not_running"

    # The ledger holds no signature and no payload, only their SHA-256.
    text = (tmp_path / "ops.jsonl").read_text(encoding="utf-8")
    assert SIG not in text
    assert all(base64.b64encode(p).decode() not in text for p in helper.payloads.values())
    assert hashlib.sha256(bytes.fromhex(SIG)).hexdigest() in text
    requests = [e for e in _events(ledger) if e["event_type"] == "ops.request"]
    results = {e["request_id"] for e in _events(ledger) if e["event_type"] == "ops.result"}
    assert all(r["request_id"] in results for r in requests)


def test_renew_needs_one_signature(tmp_path):
    service, _, _, helper, _ = _setup(tmp_path)
    assert _ask(service, "recommission.start", {"mode": "renew"})["code"] == \
        "recommission_sign_needed"
    assert helper.calls == [("activation", {})]
    assert _state(service)["run"]["current"] == "install"
    assert _sign(service, "install")["code"] == "recommission_stage_done"


def test_full_needs_roles_confirmed_in_the_console(tmp_path):
    service, _, _, helper, _ = _setup(tmp_path)
    assert _ask(service, "recommission.start", {"mode": "full"})["code"] == "recommission_no_roles"
    assert helper.calls == [] and not (tmp_path / "recommission.json").exists()


def test_a_pending_network_apply_refuses_a_start(tmp_path):
    service, ledger, _, helper, node = _setup(tmp_path)
    _confirm_roles(ledger)
    node.net_pending = True
    assert _ask(service, "recommission.start", {"mode": "full"})["code"] == "net_pending"
    assert helper.calls == []


@pytest.mark.parametrize("answer,code", [
    (HelperAnswer("signature_refused"), "recommission_signature_refused"),
    (HelperAnswer("failed"), "recommission_step_failed"),
    (HelperAnswer("done", {"purpose": "activation", "sha256": "0" * 64, "size": 1}),
     "recommission_step_failed"),  # the proposal stage must leave a proposal
    (HelperAnswer("done", {"purpose": "activation", "sha256": "zz", "size": 1}),
     "recommission_step_failed"),
    ("not an answer", "recommission_step_failed"),
])
def test_a_helper_refusal_keeps_the_stage(tmp_path, answer, code):
    service, ledger, _, helper, _ = _setup(tmp_path)
    _confirm_roles(ledger)
    _ask(service, "recommission.start", {"mode": "full"})
    helper.answer = answer
    assert _sign(service, "proposal")["code"] == code
    state = _state(service)
    assert state["run"]["current"] == "proposal"
    assert state["run"]["awaiting"]["purpose"] == "commissioning"


def test_cancel_before_install_puts_back_and_after_is_refused(tmp_path):
    service, ledger, _, helper, _ = _setup(tmp_path)
    _confirm_roles(ledger)
    _ask(service, "recommission.start", {"mode": "full"})
    assert _ask(service, "recommission.cancel", context=OLD)["code"] == "recommission_cancelled"
    assert helper.calls[-1] == ("abandon", {})
    assert _state(service)["run"]["status"] == "cancelled"
    assert _ask(service, "recommission.payload")["code"] == "recommission_nothing_to_sign"

    _ask(service, "recommission.start", {"mode": "renew"})
    _sign(service, "install")
    assert _ask(service, "recommission.cancel")["code"] == "recommission_cannot_cancel"


def test_cancel_that_cannot_put_back_says_so(tmp_path):
    service, ledger, _, helper, _ = _setup(tmp_path)
    _confirm_roles(ledger)
    _ask(service, "recommission.start", {"mode": "full"})
    helper.answer = HelperAnswer("failed")
    assert _ask(service, "recommission.cancel")["code"] == "recommission_cancel_failed"
    assert _state(service)["run"]["status"] == "running"


def test_payload_that_does_not_match_its_digest_is_not_handed_over(tmp_path):
    service, ledger, _, helper, _ = _setup(tmp_path)
    _confirm_roles(ledger)
    _ask(service, "recommission.start", {"mode": "full"})
    helper.payloads["commissioning"] = b"other bytes"
    answer = _ask(service, "recommission.payload")
    assert answer["code"] == "recommission_payload_unavailable" and "data" not in answer


def test_an_unreadable_state_is_shown_and_refuses(tmp_path):
    service, ledger, _, helper, _ = _setup(tmp_path)
    (tmp_path / "recommission.json").write_text("{not json", encoding="utf-8")
    assert _state(service)["run"] == {"unreadable": True}
    _confirm_roles(ledger)
    assert _ask(service, "recommission.start", {"mode": "full"})["code"] == \
        "recommission_state_unreadable"
    assert helper.calls == []


@pytest.mark.parametrize("verb,arguments", [
    ("recommission.start", {}),
    ("recommission.start", {"mode": "fast"}),
    ("recommission.start", {"mode": "full", "roles": ROLES}),
    ("recommission.next", {}),
    ("recommission.next", {"stage": "shell"}),
    ("recommission.next", {"stage": "proposal", "signature": SIG}),
    ("recommission.next", {"stage": "proposal", "signature": SIG.upper(), "payload_sha256": "0" * 64}),
    ("recommission.next", {"stage": "proposal", "signature": SIG[:-2], "payload_sha256": "0" * 64}),
    ("recommission.next", {"stage": "proposal", "signature": SIG, "payload_sha256": "0" * 63}),
    ("recommission.payload", {"purpose": "activation"}),
    ("recommission.cancel", {"force": True}),
])
def test_arguments_outside_the_shape_are_refused(tmp_path, verb, arguments):
    service, ledger, _, helper, _ = _setup(tmp_path)
    assert _ask(service, verb, arguments)["code"] == "request_refused"
    assert helper.calls == [] and _events(ledger) == []


# -- a helper that answers later, and the reboot asked for from tick ------------------


class LateHelper(FakeHelper):
    """Answers `started`, and the real answer only when `finish` is called."""

    def __init__(self):
        super().__init__()
        self.pending = {}

    def step(self, name, inputs):
        if name == "abandon":
            return super().step(name, inputs)
        self.pending[name] = super().step(name, inputs)
        return HelperAnswer("started")

    def result(self, name):
        return self.ready.pop(name, None) if hasattr(self, "ready") else None

    def finish(self, name):
        self.ready = getattr(self, "ready", {})
        self.ready[name] = self.pending.pop(name)


def test_a_started_step_answers_through_tick_and_is_recorded(tmp_path):
    helper = LateHelper()
    service, ledger, run, _, _ = _setup(tmp_path, helper)
    _confirm_roles(ledger)
    assert _ask(service, "recommission.start", {"mode": "full"})["code"] == \
        "recommission_step_started"
    state = _state(service)
    assert state["run"]["working"] is True and state["run"]["current"] == "draft"
    assert state["run"]["stages"][0]["status"] == "working"
    # While it works: no second press, no cancel, nothing to sign.
    assert _ask(service, "recommission.next", {"stage": "draft"})["code"] == \
        "recommission_step_running"
    assert _ask(service, "recommission.cancel")["code"] == "recommission_step_running"
    assert _ask(service, "recommission.payload")["code"] == "recommission_nothing_to_sign"
    service.tick()  # no answer yet: nothing
    assert _state(service)["run"]["working"] is True
    helper.finish("draft")
    service.tick()
    state = _state(service)
    assert state["run"]["working"] is False and state["run"]["current"] == "proposal"
    assert state["run"]["awaiting"]["purpose"] == "commissioning"
    last = [e for e in _events(ledger) if e["verb"] == "recommission.next"][-2:]
    assert last[0]["session"] is None and last[0]["arguments"] == {"stage": "draft",
                                                                  "reason": "helper"}
    assert last[1]["result"] == "recommission_sign_needed"
    assert last[1]["detail"]["reason"] == "helper"


def test_a_step_that_never_answers_fails_and_can_be_pressed_again(tmp_path):
    helper = LateHelper()
    service, ledger, run, _, _ = _setup(tmp_path, helper)
    _confirm_roles(ledger)
    _ask(service, "recommission.start", {"mode": "full"})
    now = [1_800_000_000.0]
    run.clock = lambda: now[0]
    now[0] += run.WORKING_LIMIT_S + 1
    service.tick()
    state = _state(service)
    assert state["run"]["working"] is False and state["run"]["current"] == "draft"
    assert state["run"]["last"]["code"] == "recommission_step_failed"
    assert _ask(service, "recommission.next", {"stage": "draft"})["code"] == \
        "recommission_step_started"


def test_the_reboot_is_asked_for_after_its_record_and_once(tmp_path):
    service, ledger, run, helper, node = _setup(tmp_path, automatic_reboot=True)
    assert _state(service)["reboot"] == "automatic"
    _ask(service, "recommission.start", {"mode": "renew"})
    _sign(service, "install")
    assert _ask(service, "recommission.next", {"stage": "reboot_1"})["code"] == \
        "recommission_reboot_soon"
    # The press is recorded before anything asks login1.
    assert node.reboots == 0
    assert _events(ledger)[-1]["result"] == "recommission_reboot_soon"
    service.tick()
    assert node.reboots == 1
    last = _events(ledger)[-2:]
    assert last[0]["session"] is None and last[0]["arguments"] == {"stage": "reboot_1",
                                                                  "reason": "reboot"}
    assert last[1]["result"] == "recommission_reboot_requested"
    service.tick()
    service.tick()
    assert node.reboots == 1  # asked once per stage, never again in this boot
    node.boot = BOOT_B
    node.passes[BOOT_B] = dict(node.passes[BOOT_A])
    service.tick()
    assert _state(service)["run"]["current"] == "reboot_2"
    assert node.reboots == 1


def test_a_refused_reboot_says_restart_by_hand(tmp_path):
    service, ledger, run, helper, node = _setup(tmp_path, automatic_reboot=True)
    run.reboot = lambda: "reboot_refused"
    _ask(service, "recommission.start", {"mode": "renew"})
    _sign(service, "install")
    _ask(service, "recommission.next", {"stage": "reboot_1"})
    service.tick()
    assert _events(ledger)[-1]["result"] == "recommission_reboot_by_hand"
    assert _events(ledger)[-1]["exit_status"] == "failed"
    assert _state(service)["run"]["waiting_for_boot"] is True
