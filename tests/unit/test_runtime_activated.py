"""Activation as a transaction, and three tiers that are not one (#39).

Two things are established here and they are different claims.

**The tiers.** A node whose ledger and watchdog are running can account for
itself. That is not a node that may claim a deterministic baseline or enforce
anything, and one readiness condition covering all three would let the easiest
of them speak for the other two.

**The rollback.** A pass that enables three units and fails on the fourth has
left the node in a state nobody chose. Either the whole set is granted or none
of it is.

What no test here establishes is that systemd does any of it. The adapter is
injected and the tests read the call log; `HG-01` and `HG-02` stay open.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from azazel_nexus.activation import (
    CORE_UNITS,
    ActivationLease,
    ActivationOutcome,
    ActivationRefused,
    EdgeBaselineState,
    UnitDefinition,
    UnitState,
    UnitTier,
    UnitVerdict,
)
from azazel_nexus.audit import AuditLedger, AuditUnavailable
from azazel_nexus.commissioning import CommissioningRecord, ConfirmedRole
from azazel_nexus.generation import GenerationStore, tree_digest
from azazel_nexus_runtime.activated import (
    ActivationDaemon,
    RollbackFailed,
    wired_capabilities,
)
from azazel_nexus_runtime.units import (
    UNIT_NAMES,
    DbusUnitManager,
    RecordingUnitManager,
    UnitKey,
    UnitOperationFailed,
    resolve,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNTIME = REPO_ROOT / "runtime" / "src" / "azazel_nexus_runtime"

NOW = "2026-09-20T12:00:00Z"
ACTOR = "operator@console"
DIGEST = "sha256:" + "0" * 64

EDGE_UNIT = next(d for d in CORE_UNITS if d.name == "azazel-edge-core.service")
ENFORCING = UnitDefinition(
    "azazel-enforced.service", UnitTier.ENFORCEMENT, "azenforce", "applies one intent"
)


def _lease(**kwargs) -> ActivationLease:
    kwargs.setdefault("granted_by", ACTOR)
    kwargs.setdefault("granted_at", "2026-09-19T00:00:00Z")
    kwargs.setdefault("expires_at", "2026-09-21T00:00:00Z")
    kwargs.setdefault("generation_digest", tree_digest({"suricata.yaml": b"role: observation\n"}))
    return ActivationLease(**kwargs)


def _store(tmp_path: Path) -> GenerationStore:
    store = GenerationStore(tmp_path / "generations")
    store.create(
        {"suricata.yaml": b"role: observation\n"},
        created_at=NOW,
        commissioning_digest=_record(roles=(_role(),)).digest(),
    )
    return store


def _record(*, roles=(), profiles=("hardware", "resource", "topology")):
    return CommissioningRecord(
        roles=tuple(roles), profiles_present=tuple(profiles), created_at=NOW
    )


def _role():
    return ConfirmedRole(
        composite=(("mac", "02:11:22:33:44:55"),),
        role="observation",
        confirmed_by=ACTOR,
        confirmed_at=NOW,
    )


def _ready_edge() -> EdgeBaselineState:
    return EdgeBaselineState(True, True, True, True, True)


def _daemon(tmp_path, definitions=CORE_UNITS, **kwargs):
    manager = RecordingUnitManager((d.name for d in definitions), **kwargs)
    daemon = ActivationDaemon(
        generations=_store(tmp_path),
        ledger=AuditLedger(tmp_path / "ledger.jsonl"),
        manager=manager,
        definitions=definitions,
    )
    return daemon, manager


def _events(tmp_path):
    return [e.event["event_type"] for e in AuditLedger(tmp_path / "ledger.jsonl")]


# -- the tiers are three answers -----------------------------------------


def test_supporting_units_run_before_anything_else_is_established(tmp_path):
    daemon, manager = _daemon(tmp_path)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease())
    assert set(outcome.granted) == {
        d.name for d in CORE_UNITS
        if d.wiring is None and d.tier is UnitTier.SUPPORTING
    }


def test_supporting_units_running_does_not_make_edge_baseline_ready(tmp_path):
    """The whole reason the tiers are separate.

    A node with a ledger and a watchdog can account for itself. It has not
    said anything about an Edge Core, and must not be read as having.
    """

    daemon, _ = _daemon(tmp_path)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease())
    assert outcome.granted
    assert outcome.edge_baseline_ready is False
    assert outcome.enforcement_ready is False


def test_an_empty_edge_tier_is_not_vacuously_ready(tmp_path):
    """"All units in this tier were granted" over an empty tier is true.

    Which would make a node with no Edge Core at all the most confident node
    on the network. The readiness is derived from the Edge state instead, and
    unknown never grants.
    """

    supporting = tuple(d for d in CORE_UNITS if d.tier is UnitTier.SUPPORTING)
    daemon, _ = _daemon(tmp_path, supporting)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease(), edge=None)
    assert not any(d.tier is UnitTier.EDGE_BASELINE for d in supporting)
    assert outcome.edge_baseline_ready is False


def test_an_edge_unit_is_withheld_without_installed_package_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr("azazel_nexus_runtime.activated.installed_baseline_state",
                        lambda **kwargs: EdgeBaselineState(False, False, False, False, False))
    daemon, _ = _daemon(tmp_path, CORE_UNITS)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease(), edge=None)
    verdict = next(v for v in outcome.verdicts if v.unit == EDGE_UNIT.name)
    assert not verdict.granted
    assert verdict.reason.startswith("edge_not_ready")


def test_an_edge_that_is_present_but_mismatched_names_which_check_failed(tmp_path):
    """"Edge is not ready" and "Edge's digest does not match" differ.

    The second is a security finding, and an operator acts on it differently.
    """

    daemon, _ = _daemon(tmp_path, CORE_UNITS)
    edge = EdgeBaselineState(
        package_present=True,
        version_matches=True,
        digest_matches=False,
        health_endpoint_healthy=True,
        running=True,
    )
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease(), edge=edge)
    verdict = next(v for v in outcome.verdicts if v.unit == EDGE_UNIT.name)
    assert "digest_matches" in verdict.reason
    assert outcome.edge_baseline_ready is False


def test_edge_baseline_ready_needs_all_five_checks(tmp_path):
    for index in range(5):
        flags = [True] * 5
        flags[index] = False
        state = EdgeBaselineState(*flags)
        assert state.ready is False
        assert len(state.missing()) == 1
    assert EdgeBaselineState(*([True] * 5)).ready is True


def test_an_enforcement_unit_needs_commissioning_that_edge_readiness_does_not(tmp_path):
    """A ready Edge does not make the node enforcement-ready."""

    daemon, _ = _daemon(tmp_path, CORE_UNITS + (ENFORCING,))
    outcome = daemon.activate(
        now=NOW, actor=ACTOR, lease=_lease(), edge=_ready_edge(), record=_record()
    )
    assert EDGE_UNIT.name in outcome.granted
    assert ENFORCING.name in outcome.withheld
    assert outcome.edge_baseline_ready is True
    assert outcome.enforcement_ready is False


def test_enforcement_ready_needs_a_record_and_a_granted_unit(tmp_path):
    """A record says an operator settled things. It does not say anything runs."""

    daemon, _ = _daemon(tmp_path)
    complete = _record(roles=(_role(),))
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease(), record=complete)
    assert complete.enforcement_ready is True
    assert outcome.enforcement_ready is False, (
        "no enforcement unit is governed, so nothing is running that could act"
    )


def test_enforcement_is_ready_when_both_halves_hold(tmp_path):
    daemon, _ = _daemon(tmp_path, CORE_UNITS + (ENFORCING,))
    outcome = daemon.activate(
        now=NOW, actor=ACTOR, lease=_lease(), record=_record(roles=(_role(),))
    )
    assert outcome.enforcement_ready is True


def test_daemon_withholds_enforcement_for_a_different_complete_record(tmp_path):
    daemon, manager = _daemon(tmp_path, CORE_UNITS + (ENFORCING,))
    record = CommissioningRecord(
        roles=(_role(),), profiles_present=("hardware", "resource", "topology"),
        created_at="2026-09-19T00:00:00Z",
    )
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease(), record=record)
    assert not outcome.enforcement_ready
    assert ENFORCING.name in outcome.withheld
    assert manager.state(ENFORCING.name) is UnitState.MASKED
    assert next(v for v in outcome.verdicts if v.unit == ENFORCING.name).reason.startswith(
        "commissioning_generation_mismatch"
    )


def test_an_outcome_built_by_hand_is_not_enforcement_ready():
    """The safe direction for a field nobody supplied."""

    outcome = ActivationOutcome(
        generation=1,
        verdicts=(UnitVerdict("azazel-enforced.service", True, "granted"),),
        record=CommissioningRecord(
            roles=(_role(),),
            profiles_present=("hardware", "resource", "topology"),
            created_at=NOW,
        ),
    )
    assert outcome.enforcement_ready is False


# -- the lease -----------------------------------------------------------


def _reason_for(outcome, reason: str) -> list:
    """Verdicts that should carry `reason`: every unit needing no wiring.

    A unit whose capability this build does not wire is withheld for that,
    ahead of anything about the node -- so it never reports the node-level
    reason these tests are about. Asserting over *every* verdict would either
    fail or have to be loosened to "some", and "some" would pass on a pass
    that granted the rest.
    """

    return [
        v
        for v in outcome.verdicts
        if any(d.name == v.unit and d.wiring is None for d in CORE_UNITS)
    ]


def test_nothing_is_widened_without_a_lease(tmp_path):
    daemon, manager = _daemon(tmp_path)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=None)
    assert outcome.granted == ()
    assert all(call[0] == "mask" for call in manager.calls)
    node_level = _reason_for(outcome, "lease_absent")
    assert node_level, "no unit reached the lease check"
    assert all(v.reason.startswith("lease_absent") for v in node_level)


def test_runtime_rejects_lease_for_a_different_configuration(tmp_path):
    daemon, manager = _daemon(tmp_path)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease(generation_digest="sha256:" + "f" * 64))
    assert outcome.granted == ()
    assert all(call[0] == "mask" for call in manager.calls)
    assert _reason_for(outcome, "lease_generation_mismatch")
    assert "activation.unit_granted" not in _events(tmp_path)


def test_an_expired_lease_widens_nothing(tmp_path):
    daemon, manager = _daemon(tmp_path)
    expired = _lease(
        granted_at="2026-09-01T00:00:00Z", expires_at="2026-09-02T00:00:00Z"
    )
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=expired)
    assert outcome.granted == ()
    node_level = _reason_for(outcome, "lease_expired")
    assert node_level, "no unit reached the lease check"
    assert all(v.reason.startswith("lease_expired") for v in node_level)


def test_a_lease_that_has_not_begun_widens_nothing(tmp_path):
    daemon, _ = _daemon(tmp_path)
    future = _lease(
        granted_at="2026-12-01T00:00:00Z", expires_at="2026-12-02T00:00:00Z"
    )
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=future)
    assert outcome.granted == ()


def test_a_lease_that_expires_before_it_begins_cannot_be_built():
    """It would be refused on every boot and read as a fault."""

    with pytest.raises(ActivationRefused):
        _lease(granted_at="2026-09-21T00:00:00Z", expires_at="2026-09-20T00:00:00Z")


def test_a_lease_must_name_who_granted_it():
    with pytest.raises(ActivationRefused):
        _lease(granted_by="   ")


def test_the_lease_reads_the_clock_it_is_given(tmp_path):
    """A component that decided its own permission's expiry from its own clock."""

    lease = _lease()
    assert lease.valid_at("2026-09-20T00:00:00Z")
    assert not lease.valid_at("2026-09-25T00:00:00Z")
    assert not lease.valid_at("2026-09-01T00:00:00Z")


def test_health_that_was_not_established_widens_nothing(tmp_path):
    daemon, _ = _daemon(tmp_path)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease(), healthy=False)
    assert outcome.granted == ()
    node_level = _reason_for(outcome, "health_not_established")
    assert node_level, "no unit reached the health check"
    assert all(v.reason.startswith("health_not_established") for v in node_level)


# -- activation is a transaction -----------------------------------------


def test_a_failure_part_way_through_takes_back_what_succeeded(tmp_path):
    """Either the whole set is granted or none of it is.

    Three units enabled and a fourth that failed is a state nobody chose.
    """

    daemon, manager = _daemon(tmp_path, fail_on="azazel-watchdog.service")
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease())

    assert "azazel-watchdog.service" in outcome.withheld
    for definition in CORE_UNITS:
        assert manager.state(definition.name) is UnitState.MASKED, (
            f"{definition.name} was left widened after a failed pass"
        )


def test_the_rollback_is_recorded_with_what_it_took_back(tmp_path):
    daemon, _ = _daemon(tmp_path, fail_on="azazel-watchdog.service")
    daemon.activate(now=NOW, actor=ACTOR, lease=_lease())

    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    rollback = next(
        e for e in ledger if e.event["event_type"] == "activation.rolled_back"
    )
    assert "azazel-commissiond.service" in rollback.event["masked_again"]
    assert rollback.event["could_not_mask"] == []
    assert "azazel-watchdog.service" in rollback.event["widened"], (
        "the unit whose widening failed part way is not listed as widened. "
        "It was: the call changed the unit before it raised, and a record "
        "that omits it describes a rollback of something else"
    )


def test_a_unit_withheld_by_policy_does_not_trigger_a_rollback(tmp_path):
    """A withheld unit is the decision working, not the manager failing."""

    daemon, manager = _daemon(tmp_path, CORE_UNITS + (ENFORCING,))
    daemon.activate(now=NOW, actor=ACTOR, lease=_lease(), record=None)
    assert "activation.rolled_back" not in _events(tmp_path)
    assert manager.state("azazel-auditd.service") is UnitState.ENABLED


def test_a_rollback_whose_own_masking_fails_narrows_further_and_raises(tmp_path):
    """There is no failure of a rollback whose answer is to widen.

    Isolated from the escalation below on purpose. Both paths end in
    `RollbackFailed`, so a single test that only asserted the exception was
    satisfied by *either* guard -- and each of them could then be deleted
    while the test stayed green. This one arranges for the library's own
    narrowing to succeed and only the rollback's masking to fail.
    """

    class FailsOnSecondMask(RecordingUnitManager):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._masked_once: set[str] = set()

        def mask(self, unit):
            self.calls.append(("mask", unit))
            if unit in self._masked_once:
                raise UnitOperationFailed(f"{unit} will not mask a second time")
            self._masked_once.add(unit)
            self._states[unit] = UnitState.MASKED

    manager = FailsOnSecondMask(
        (d.name for d in CORE_UNITS), fail_on="azazel-watchdog.service"
    )
    daemon = ActivationDaemon(
        generations=_store(tmp_path),
        ledger=AuditLedger(tmp_path / "ledger.jsonl"),
        manager=manager,
    )
    with pytest.raises(RollbackFailed):
        daemon.activate(now=NOW, actor=ACTOR, lease=_lease())

    types = _events(tmp_path)
    assert "activation.rollback_failed" in types
    assert "activation.unit_would_not_mask" not in types, (
        "the library's own narrowing was supposed to succeed here; this test "
        "is about the rollback's masking and nothing else"
    )


def test_a_narrowing_the_library_could_not_do_is_escalated(tmp_path):
    """The other guard, on its own.

    Nothing was widened -- there is no generation, so the pass withholds
    everything -- and the masking that withholding requires is what fails.
    No rollback is due, so only the escalation can report this.
    """

    class WontMask(RecordingUnitManager):
        def mask(self, unit):
            self.calls.append(("mask", unit))
            raise UnitOperationFailed(f"{unit} will not mask")

    manager = WontMask(d.name for d in CORE_UNITS)
    daemon = ActivationDaemon(
        generations=GenerationStore(tmp_path / "nothing-promoted"),
        ledger=AuditLedger(tmp_path / "ledger.jsonl"),
        manager=manager,
    )
    with pytest.raises(RollbackFailed):
        daemon.activate(now=NOW, actor=ACTOR, lease=_lease())

    types = _events(tmp_path)
    assert "activation.unit_would_not_mask" in types
    assert "activation.rolled_back" not in types, (
        "nothing was widened, so there was nothing to roll back"
    )
    escalation = next(
        e
        for e in AuditLedger(tmp_path / "ledger.jsonl")
        if e.event["event_type"] == "activation.rollback_failed"
    )
    assert escalation.event["still_unreachable"]


def test_audit_failure_does_not_skip_escalation_after_a_mask_failure(tmp_path):
    class FailsFirstMask(RecordingUnitManager):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._failed_once = False

        def mask(self, unit):
            self.calls.append(("mask", unit))
            if unit == CORE_UNITS[0].name and not self._failed_once:
                self._failed_once = True
                raise UnitOperationFailed(f"{unit} did not mask")
            self._states[unit] = UnitState.MASKED

    class UnavailableLedger:
        def append(self, _event):
            raise AuditUnavailable("synthetic ledger outage")

    manager = FailsFirstMask(d.name for d in CORE_UNITS)
    daemon = ActivationDaemon(
        generations=GenerationStore(tmp_path / "nothing-promoted"),
        ledger=UnavailableLedger(),
        manager=manager,
    )
    with pytest.raises(AuditUnavailable):
        daemon.activate(now=NOW, actor=ACTOR, lease=_lease())

    assert all(manager.state(definition.name) is UnitState.MASKED for definition in CORE_UNITS)
    assert len(manager.calls) == len(CORE_UNITS) * 2


def test_malformed_generation_metadata_withholds_and_masks_all_governed_units(tmp_path):
    generations = tmp_path / "generations"
    broken = generations / "1"
    broken.mkdir(parents=True)
    (broken / "generation.json").write_text("{broken", encoding="utf-8")

    manager = RecordingUnitManager(d.name for d in CORE_UNITS)
    manager._states = {d.name: UnitState.ENABLED for d in CORE_UNITS}
    daemon = ActivationDaemon(
        generations=GenerationStore(generations),
        ledger=AuditLedger(tmp_path / "ledger.jsonl"),
        manager=manager,
    )

    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease())
    assert outcome.granted == ()
    assert all(verdict.reason.startswith("generation_unverified") for verdict in outcome.verdicts)

    assert all(manager.state(definition.name) is UnitState.MASKED for definition in CORE_UNITS)
    assert _events(tmp_path) == ["activation.refused"]


def test_unexpected_generation_reader_error_still_escalates(tmp_path, monkeypatch):
    daemon, manager = _daemon(tmp_path)

    def broken_reader():
        raise RuntimeError("unexpected reader defect")

    monkeypatch.setattr(daemon.generations, "current", broken_reader)
    with pytest.raises(RuntimeError, match="unexpected reader defect"):
        daemon.activate(now=NOW, actor=ACTOR, lease=_lease())
    assert all(manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS)
    assert _events(tmp_path) == ["activation.composition_failed"]


def test_a_unit_half_widened_is_still_taken_back(tmp_path):
    """The recorder notes the attempt before the call, not after.

    A rollback that only knew about calls that returned cleanly would leave
    behind exactly the unit whose widening failed part way.
    """

    daemon, manager = _daemon(tmp_path, fail_on="azazel-auditd.service")
    daemon.activate(now=NOW, actor=ACTOR, lease=_lease())
    assert manager.state("azazel-auditd.service") is UnitState.MASKED


# -- no caller-supplied strings ------------------------------------------


def test_a_unit_is_addressed_by_key_and_never_by_name():
    assert resolve("auditd") == "azazel-auditd.service"
    for attempt in (
        "azazel-auditd.service",
        "../../etc/systemd/system/evil.service",
        "sshd.service",
        "auditd; rm -rf /",
        "",
    ):
        with pytest.raises(UnitOperationFailed):
            resolve(attempt)


def test_the_key_table_covers_exactly_the_governed_units():
    assert set(UNIT_NAMES.values()) == {d.name for d in CORE_UNITS}
    assert set(UNIT_NAMES) == set(UnitKey)


def test_the_controllers_own_unit_has_no_key():
    """A key for it would be a way to ask for it."""

    from azazel_nexus.activation import ACTIVATION_CONTROLLER_UNIT

    assert ACTIVATION_CONTROLLER_UNIT not in UNIT_NAMES.values()


def test_the_dbus_adapter_passes_a_method_and_a_unit_and_nothing_else():
    calls = []
    states = {"azazel-auditd.service": "masked"}

    def call(method, unit):
        calls.append((method, unit))
        if method == "UnmaskUnitFiles":
            states[unit] = "disabled"
        elif method == "EnableUnitFiles":
            states[unit] = "enabled"
        elif method == "MaskUnitFiles":
            states[unit] = "masked"
        if method == "GetUnitFileState":
            return states[unit]

    manager = DbusUnitManager(call=call)
    manager.unmask_and_enable("azazel-auditd.service")
    manager.mask("azazel-auditd.service")
    assert calls == [
        ("UnmaskUnitFiles", "azazel-auditd.service"),
        ("EnableUnitFiles", "azazel-auditd.service"),
        ("GetUnitFileState", "azazel-auditd.service"),
        ("MaskUnitFiles", "azazel-auditd.service"),
        ("GetUnitFileState", "azazel-auditd.service"),
    ]
    assert all(method in DbusUnitManager.METHODS for method, _ in calls)


@pytest.mark.parametrize("answer,expected", [
    ("enabled", UnitState.ENABLED),
    ("enabled-runtime", UnitState.DISABLED),
    ("linked", UnitState.DISABLED),
    ("linked-runtime", UnitState.DISABLED),
    ("alias", UnitState.DISABLED),
    ("masked", UnitState.MASKED),
    ("masked-runtime", UnitState.MASKED),
])
def test_only_a_persistent_enabled_reads_as_enabled(answer, expected):
    """#251 L-6: runtime enablement, a linked or an alias unit file is not a grant."""
    manager = DbusUnitManager(call=lambda method, unit: answer)
    assert manager.state("azazel-auditd.service") is expected


@pytest.mark.parametrize("after_enable", ["enabled-runtime", "linked", "linked-runtime", "alias"])
def test_an_enable_that_leaves_a_non_persistent_state_is_a_manager_failure(after_enable):
    states = {"azazel-auditd.service": "masked"}

    def call(method, unit):
        if method == "UnmaskUnitFiles":
            states[unit] = "disabled"
        elif method == "EnableUnitFiles":
            states[unit] = after_enable
        if method == "GetUnitFileState":
            return states[unit]

    with pytest.raises(UnitOperationFailed, match="did not report.*enabled"):
        DbusUnitManager(call=call).unmask_and_enable("azazel-auditd.service")


def test_the_adapter_cannot_start_a_unit():
    """Activation decides what runs at the next boot.

    Starting a service now is a different act with a different blast radius,
    and this daemon does not have the verb for it.
    """

    assert "StartUnit" not in DbusUnitManager.METHODS
    assert not hasattr(DbusUnitManager, "start")


def test_the_dbus_adapter_refuses_units_outside_its_fixed_table():
    manager = DbusUnitManager(call=lambda *_: pytest.fail("must not call D-Bus"))
    with pytest.raises(UnitOperationFailed):
        manager.mask("sshd.service")


def test_a_mask_reply_that_did_not_take_effect_is_a_manager_failure():
    manager = DbusUnitManager(call=lambda method, unit: "enabled")
    with pytest.raises(UnitOperationFailed, match="did not report.*masked"):
        manager.mask("azazel-auditd.service")


#: The modules allowed to start a process, contained the way
#: `fabric_boundary.py` contains the Fabric import.
#:
#: **Two, and the count is asserted.** Until Nexus#114 it was one; the
#: second was `mio_supervisor.py`, which started and watched the local model
#: server, and left with it (ADR-0016). The other is `debian_packages.py`, the
#: fixed dpkg observer.
#:
#: Naming each one is the point: you can say where this product executes, and
#: a third module cannot acquire the ability by accident.
#:
#: `az-edge-probed` has to run the Edge health contract; there is no D-Bus
#: method for "execute this binary", and Nexus#72 fixed that the health answer
#: is obtained by running the contract. Containing it in one module keeps the
#: property this scan exists for -- that you can name the places that execute
#: -- instead of trading it away. `tests/unit/test_edge_probed.py` holds the
#: narrower rules that apply inside it.
#:
#: The third (ADR-0028 D2, D6 a) is `ops_netroles.py`, the operations
#: service's network roles: it runs only `/usr/sbin/ip` and `/usr/sbin/nft`
#: (`Host.run` refuses anything else) with argument vectors built from
#: validated interface names, no shell. `tests/unit/test_opsd_netroles.py`
#: holds its narrower rules.
#:
#: ADR-0029 added two, each for one fixed program of the Edge-directed decoy:
#: `decoy_shape.py` runs `nft`, `tc` and `ip` with fixed argv (the decoy's
#: table and delay), and `wan_suricata.py` replaces itself with
#: `/usr/bin/suricata` (`os.execv`, one fixed argv). Their narrower rules are
#: in `tests/unit/test_decoy.py`.
#:
#: ADR-0028 D6 d added `ops_bandwidth.py`, the operator-set bandwidth limits:
#: it runs only `/usr/sbin/tc` and `/usr/sbin/ip` (`BwHost.run` refuses
#: anything else), `tc -batch -` with lines built from validated addresses
#: and numbers for `br0` only, no shell. `tests/unit/test_opsd_bandwidth.py`
#: holds its narrower rules.
EXECUTING_MODULES = {"edge_probed.py", "debian_packages.py", "ops_netroles.py",
                     "decoy_shape.py", "wan_suricata.py", "ops_bandwidth.py"}

#: Kept as the old name so that a reader of the history sees the boundary
#: move rather than a rename.
EXECUTING_MODULE = "edge_probed.py"


def test_only_six_named_modules_may_execute():
    """A new executor requires a deliberate change to this exact allowlist."""

    assert EXECUTING_MODULES == {"edge_probed.py", "debian_packages.py", "ops_netroles.py",
                                 "decoy_shape.py", "wan_suricata.py", "ops_bandwidth.py"}
    for name in sorted(EXECUTING_MODULES):
        path = RUNTIME / name
        assert path.exists(), f"{name} is exempt and does not exist"
        text = path.read_text(encoding="utf-8")
        assert "subprocess" in text or "os.execv" in text, (
            f"{name} is exempt from the execution scan and starts nothing. "
            "An exemption nothing uses is a hole held open for nothing"
        )


def test_the_runtime_builds_no_command_line_anywhere_but_the_probe():
    """Only the probe and the fixed dpkg observer may start processes.

    The systemd D-Bus route takes a unit name as a typed parameter. The package
    observer is separately reviewed and tested against one absolute executable,
    fixed argv/environment, bounded stdout/time, and no shell. The exemption is
    by exact module name, so a new module cannot acquire it accidentally.
    """

    offenders: dict[str, list[str]] = {}
    for path in sorted(RUNTIME.rglob("*.py")):
        if path.name in EXECUTING_MODULES:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found.update(
                    alias.name
                    for alias in node.names
                    if alias.name.split(".")[0] in {"subprocess", "shlex", "pty", "os"}
                    and alias.name.split(".")[0] != "os"
                )
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in {"subprocess", "shlex", "pty"}:
                    found.add(node.module)
            elif isinstance(node, ast.Attribute) and node.attr in {
                "system",
                "popen",
                "execv",
                "execve",
                "spawnv",
            }:
                found.add(node.attr)
        if found:
            offenders[path.name] = sorted(found)
    assert offenders == {}, f"{offenders} can execute something"


def test_the_exempt_module_exists_and_still_executes():
    """A named exemption for a module that stopped executing is dead weight.

    Worse, it is dead weight that silently re-arms: the next module given
    that name inherits an exemption nobody meant it to have.
    """

    exempt = RUNTIME / EXECUTING_MODULE
    assert exempt.is_file(), f"{EXECUTING_MODULE} is exempted and does not exist"
    tree = ast.parse(exempt.read_text(encoding="utf-8"))
    imported = {
        alias.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert "subprocess" in imported, (
        f"{EXECUTING_MODULE} no longer executes anything; remove its exemption "
        "rather than leaving it for the next module with that name"
    )


# -- what this distribution can serve, read from the distribution ---------


def test_this_build_wires_nothing():
    """No unit needs a wiring capability (the fetcher and locald left with
    ADR-0016), so the distribution answers the empty set."""

    assert wired_capabilities() == frozenset()


def test_a_pass_withholds_nothing_for_wiring(tmp_path):
    """The daemon's default is the real answer, and it withholds no unit for it."""

    daemon, _ = _daemon(tmp_path)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease())
    assert not any(v.reason.startswith("wiring_absent") for v in outcome.verdicts)
    assert "azazel-model-fetchd.service" not in outcome.withheld + outcome.granted


def test_lease_bearing_pass_loads_edge_evidence_without_claiming_ready(tmp_path, monkeypatch):
    seen = []
    def installed(*, now):
        seen.append(now)
        return EdgeBaselineState(True, True, True, True, False)
    monkeypatch.setattr("azazel_nexus_runtime.activated.installed_baseline_state", installed)
    daemon, _ = _daemon(tmp_path)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=_lease())
    assert seen == [NOW]
    assert EDGE_UNIT.name in outcome.granted
    assert not outcome.edge_baseline_ready


def test_refusing_pass_does_not_load_edge_evidence(tmp_path, monkeypatch):
    def unexpected(**kwargs):
        pytest.fail("refusing boot pass must keep edge=None")
    monkeypatch.setattr("azazel_nexus_runtime.activated.installed_baseline_state", unexpected)
    daemon, _ = _daemon(tmp_path)
    outcome = daemon.activate(now=NOW, actor=ACTOR, lease=None, healthy=False, edge=None)
    assert not outcome.granted
    assert outcome.edge is None
