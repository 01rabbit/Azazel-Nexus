"""A later start of the controller in a boot whose pass granted (pilot 2026-12-12).

Every governed unit carries `Requires=` and `After=` on
`azazel-activated.service`, and the controller exits after READY. So a later
start of a governed unit in the same boot -- an operator's `systemctl start`,
ADR-0028's `service.restart` through az-opsd (systemd's `RestartUnit`), a
unit's own `Restart=` -- queues a start of the controller again. Before this
change that second start ran a full pass: it removed every marker, remasked
every governed unit, met the first pass's units running (no stop authority),
ended in `RollbackFailed` and left the node narrowed (M-5). On the pilot the
operator's starts after a `granted=11` pass did exactly that.

One pass per boot: while this boot's recorded grant is in use, a later start
records that and changes nothing (`EarlierPassInForce`), and the unit that
pulled the controller in is still gated by the earlier pass's marker. Any
doubt runs the full pass exactly as before; `test_runtime_activated_second_pass.py`
keeps pinning that path (running units without a marker end in
`RollbackFailed`).

Same fake manager, temporary root and in-memory key as
``test_runtime_activation_pass.py`` (whose ``world`` fixture is reused), and
the fake system bus of ``test_runtime_activated_second_pass.py``.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from azazel_nexus.activation import CORE_UNITS, UnitState
from azazel_nexus.activation_pass_summary import build_summary
from azazel_nexus.audit import AuditChainBroken, AuditLedger, AuditUnavailable
from azazel_nexus_runtime import activated, activation_markers, systemd_notify
from azazel_nexus_runtime.activated import EarlierPassInForce
from azazel_nexus_runtime.ops_contract import GOVERNED_RESTARTABLE_UNITS

from test_runtime_activation_pass import NOW, SCOPE, world  # noqa: F401 - fixture
from test_runtime_activated_second_pass import FakeSystemd

BOOT = "6b0f1c9e-1c1a-4f0e-9a51-0d6f3c2b7a10"
OTHER_BOOT = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
UNIT_DIR = Path(__file__).resolve().parents[2] / "packaging" / "systemd"
CONTROLLER = "azazel-activated.service"


@pytest.fixture
def granted(world, monkeypatch):  # noqa: F811 - the reused fixture
    """This boot's first pass granted SCOPE, and its units are now running."""
    monkeypatch.setattr(activated, "read_boot_id", lambda: BOOT)
    outcome = world.run()
    assert sorted(outcome.granted) == list(SCOPE)
    _running(world, SCOPE)
    world.raised.clear()
    world.manager.calls.clear()
    world.manager.timeline.clear()
    return world


def _running(world, units):  # noqa: F811
    world.manager._inactive.difference_update(units)


def _summary_bytes(world):  # noqa: F811
    return (world.root / "run/azazel-activation/last-pass").read_bytes()


def _later_start(world):  # noqa: F811
    return activated._run_once(manager=world.manager, root=world.root, now=NOW,
                               actor="test", producers=world.producers())


def test_a_later_start_while_the_grant_runs_changes_nothing(granted):
    world = granted
    before_events = world.events()
    before_summary = _summary_bytes(world)
    inputs_sequence = [entry.sequence for entry in AuditLedger(world.ledger_path)
                       if entry.event["event_type"] == "activation.inputs_incomplete"][-1]

    held = _later_start(world)

    assert isinstance(held, EarlierPassInForce)
    assert held.granted == tuple(SCOPE) and held.active == tuple(
        d.name for d in CORE_UNITS if d.name in SCOPE)
    assert held.pass_sequence == inputs_sequence
    # Nothing masked, unmasked or reloaded; the markers and the summary stand.
    assert world.manager.timeline == []
    assert world.markers() == list(SCOPE)
    assert _summary_bytes(world) == before_summary
    for unit in SCOPE:
        assert world.manager.state(unit) is UnitState.ENABLED
    # Exactly one record, unit names and a sequence only.
    events = world.events()
    assert events[:-1] == before_events
    assert events[-1] == {
        "event_type": "activation.earlier_pass_in_force",
        "grant_markers": list(SCOPE),
        "active_units": list(held.active),
        "pass_sequence": inputs_sequence,
        "occurred_at": NOW,
        "actor": "test",
    }
    # No decision: no floor moved.
    assert world.raised == []


def test_each_later_start_is_recorded_and_keeps_the_same_grant(granted):
    world = granted
    first = _later_start(world)
    second = _later_start(world)
    assert first == second
    kept = [e for e in world.events() if e["event_type"] == "activation.earlier_pass_in_force"]
    assert len(kept) == 2 and kept[0] == kept[1]
    assert world.markers() == list(SCOPE)
    assert world.manager.timeline == []


def test_with_nothing_of_the_grant_running_the_full_pass_runs(granted):
    """A soft-reboot keeps `/run` and the boot id but stops every unit (#251 L-7)."""
    world = granted
    world.manager._inactive.update(SCOPE)
    count = len(world.events())

    outcome = _later_start(world)

    assert not isinstance(outcome, EarlierPassInForce)
    types = [e["event_type"] for e in world.events()[count:]]
    assert types[0] == "activation.evidence_preflight_masked"
    assert "activation.inputs_incomplete" in types
    assert "activation.earlier_pass_in_force" not in types


def test_a_summary_of_another_boot_runs_the_full_pass(granted, monkeypatch):
    world = granted
    monkeypatch.setattr(activated, "read_boot_id", lambda: OTHER_BOOT)
    count = len(world.events())
    outcome = _later_start(world)
    assert not isinstance(outcome, EarlierPassInForce)
    assert world.events()[count]["event_type"] == "activation.evidence_preflight_masked"


def test_an_unreadable_boot_id_runs_the_full_pass(granted, monkeypatch):
    world = granted
    monkeypatch.setattr(activated, "read_boot_id", lambda: None)
    outcome = _later_start(world)
    assert not isinstance(outcome, EarlierPassInForce)


def test_a_running_unit_without_a_marker_runs_the_full_pass(granted):
    """Not the earlier grant: the full pass and its containment, as M-5 pins."""
    world = granted
    stray = next(d.name for d in CORE_UNITS if d.name not in SCOPE)
    world.manager.unmask_and_enable(stray)
    _running(world, [stray])
    count = len(world.events())
    outcome = _later_start(world)
    assert not isinstance(outcome, EarlierPassInForce)
    assert world.events()[count]["event_type"] == "activation.evidence_preflight_masked"


@pytest.mark.parametrize("change", ["withdrawn", "extra", "summary_absent"])
def test_markers_that_are_not_the_recorded_grant_run_the_full_pass(granted, change):
    world = granted
    directory = world.root / "run/azazel-activation/granted"
    if change == "withdrawn":
        (directory / SCOPE[0]).unlink()
    elif change == "extra":
        extra = directory / "azazel-mio-referenced.service"
        extra.write_text("")
        extra.chmod(0o644)
    else:
        (world.root / "run/azazel-activation/last-pass").unlink()
    count = len(world.events())
    outcome = _later_start(world)
    assert not isinstance(outcome, EarlierPassInForce)
    assert world.events()[count]["event_type"] == "activation.evidence_preflight_masked"


def test_a_broken_ledger_gives_the_full_pass_and_its_refusal(granted):
    """The same refusal and containment as before (test_runtime_activation_withdraw)."""
    world = granted
    with world.ledger_path.open("ab") as handle:
        handle.write(b'{"sequence": 99, "pre')
    with pytest.raises(AuditChainBroken):
        _later_start(world)
    assert world.markers() is None
    assert all(world.manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS)


def test_a_record_that_cannot_be_appended_fails_without_changing_anything(granted, monkeypatch):
    world = granted
    before = world.events()
    original = AuditLedger.append

    def append(self, event, *args, **kwargs):
        if event.get("event_type") == "activation.earlier_pass_in_force":
            raise AuditUnavailable("synthetic")
        return original(self, event, *args, **kwargs)

    monkeypatch.setattr(AuditLedger, "append", append)
    with pytest.raises(RuntimeError, match="nothing was changed") as raised:
        _later_start(world)
    # Marked narrowed: `_locked_pass` neither narrows nor sends READY.
    assert raised.value.narrowed is True
    assert world.events() == before
    assert world.markers() == list(SCOPE)
    assert world.manager.timeline == []


# -- through the lock and READY -----------------------------------------------


def _locked(world, **kwargs):  # noqa: F811
    return activated._locked_pass(manager=world.manager, root=world.root, now=NOW,
                                  actor="test", invocation_id="0" * 32,
                                  producers=world.producers(), **kwargs)


def test_the_later_start_sends_ready_and_leaves_the_grant(granted, monkeypatch):
    world = granted
    sent = []
    monkeypatch.setattr(systemd_notify, "notify_ready", lambda: sent.append("ready"))
    monkeypatch.setattr(systemd_notify, "notify_barrier", lambda: sent.append("barrier"))
    outcome = _locked(world)
    assert isinstance(outcome, EarlierPassInForce)
    assert sent == ["ready", "barrier"]
    assert world.markers() == list(SCOPE)
    assert world.manager.timeline == []


def test_a_failed_ready_on_the_later_start_withdraws_nothing(granted, monkeypatch):
    """No READY: the start that pulled the controller in fails; the grant in use stays."""
    world = granted

    def refuse():
        raise OSError("synthetic")

    monkeypatch.setattr(systemd_notify, "notify_ready", refuse)
    with pytest.raises(RuntimeError, match="nothing was changed"):
        _locked(world)
    assert world.markers() == list(SCOPE)
    assert world.manager.timeline == []
    assert world.events()[-1]["event_type"] == "activation.earlier_pass_in_force"


# -- through the fake system bus (the pilot's case, M-5) -----------------------


#: What the pilot's first pass granted and was running when the operator
#: started the decoy units again.
PILOT_GRANT = sorted(name for name in activation_markers.GRANTABLE_UNITS
                     if name in {d.name for d in CORE_UNITS})


@pytest.fixture
def recorded_root(tmp_path, monkeypatch):
    """A root as a recorded granting pass left it: markers, ledger record, summary."""
    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid())
    monkeypatch.setattr(activated, "read_boot_id", lambda: BOOT)
    parent = tmp_path / "run" / "azazel-activation"
    parent.mkdir(parents=True)
    parent.chmod(0o755)
    assert activation_markers.write_grant_markers(PILOT_GRANT, tmp_path)
    ledger = AuditLedger(tmp_path / "var/lib/azazel/state/activation.jsonl")
    entry = ledger.append({
        "event_type": "activation.inputs_incomplete", "observed_inputs": {},
        "missing_producers": [], "grant_markers": PILOT_GRANT, "generation": 3,
        "occurred_at": NOW, "actor": "azazel-activated",
    })
    activation_markers.write_pass_summary(build_summary(
        boot_id=BOOT, occurred_at=NOW, generation=3, granted=PILOT_GRANT, withheld={},
        missing_producers=[], health_findings=None, ledger_sequence=entry.sequence),
        tmp_path)
    return tmp_path


def test_the_pilot_case_reads_only_and_keeps_every_marker(recorded_root):
    systemd = FakeSystemd(running=PILOT_GRANT)
    for name in systemd.files:  # the rest, as the installer and the first pass left them
        if name not in PILOT_GRANT:
            systemd.files[name] = "masked"

    held = activated._run_once(manager=systemd.manager(), root=recorded_root, now=NOW,
                               actor="azazel-activated")

    assert isinstance(held, EarlierPassInForce)
    assert held.active == tuple(d.name for d in CORE_UNITS if d.name in PILOT_GRANT)
    # Reads only: no mask, unmask, enable, reload, start or stop.
    assert set(systemd.members) <= {"GetUnit", "Get", "GetUnitFileState"}
    assert "MaskUnitFiles" not in systemd.members and "Reload" not in systemd.members
    assert all(systemd.files[name] == "enabled" for name in PILOT_GRANT)
    assert systemd.active == set(PILOT_GRANT)
    assert sorted(activation_markers.present_grant_markers(recorded_root)) == PILOT_GRANT


def test_the_pilot_case_without_the_record_is_the_old_rollback(recorded_root):
    """No verified record of the grant: the full pass, and M-5's RollbackFailed."""
    (recorded_root / "run/azazel-activation/last-pass").unlink()
    systemd = FakeSystemd(running=PILOT_GRANT)
    with pytest.raises(activated.RollbackFailed):
        activated._run_once(manager=systemd.manager(), root=recorded_root, now=NOW,
                            actor="azazel-activated")


# -- ADR-0028 service.restart ---------------------------------------------------


def _settings(text):
    found = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and not line.startswith("#"):
            found.setdefault(key, []).append(value)
    return found


@pytest.mark.parametrize("unit", list(GOVERNED_RESTARTABLE_UNITS))
def test_a_restart_through_opsd_pulls_the_controller_in(unit):
    """Why the restart reaches this path at all: `RestartUnit` of a governed unit
    queues a start of every `Requires=` dependency that is not running, and
    the controller has exited after its READY. The controller then finds this
    boot's grant in force (above) and changes nothing; with the earlier
    behavior it ran a second full pass and narrowed the node.
    """
    settings = _settings((UNIT_DIR / unit).read_text(encoding="utf-8"))
    assert CONTROLLER in settings["Requires"] and CONTROLLER in settings["After"]
    controller = _settings((UNIT_DIR / CONTROLLER).read_text(encoding="utf-8"))
    # Not kept active after its exit (the owner-adopted lifetime contract,
    # test_runtime_bootstrap_lifetime.py): the pull-in is answered by the pass.
    assert "RemainAfterExit" not in controller
    assert controller["Type"] == ["notify"]


def test_a_restart_of_a_granted_unit_finds_the_grant_in_force(granted):
    """The restarted unit is stopped first; the others of the grant still run."""
    world = granted
    restarted = next(u for u in GOVERNED_RESTARTABLE_UNITS if u in SCOPE)
    world.manager._inactive.add(restarted)
    held = _later_start(world)
    assert isinstance(held, EarlierPassInForce)
    assert restarted not in held.active
    assert restarted in held.granted
    assert world.markers() == list(SCOPE)
    assert world.manager.timeline == []


# -- the journal line after a narrowing ----------------------------------------


def test_the_narrowing_says_whether_it_left_anything_unconfirmed(granted, capsys):
    """`_emergency_narrow` always raises; the line no longer calls that a failure."""
    world = granted
    world.manager._inactive.update(SCOPE)
    with pytest.raises(RuntimeError) as raised:
        activated._emergency_narrow(world.manager, world.root, "synthetic")
    assert raised.value.remask_failures == ()

    _running(world, SCOPE[:1])
    world.manager.unmask_and_enable(SCOPE[0])
    world.manager.is_inactive = lambda unit: unit != SCOPE[0]
    with pytest.raises(RuntimeError) as raised:
        activated._emergency_narrow(world.manager, world.root, "synthetic")
    assert raised.value.remask_failures == (f"{SCOPE[0]}: UnitOperationFailed",)


@pytest.mark.parametrize("running,line", [
    ((), "az-activated narrowed every governed unit after an unexpected error"),
    (SCOPE[:1], f"az-activated the narrowing after an unexpected error left 1 unconfirmed: "
                f"{SCOPE[0]}: UnitOperationFailed"),
])
def test_the_locked_pass_names_a_completed_narrowing_as_such(granted, monkeypatch, capsys,
                                                              running, line):
    world = granted
    # The fake reads a masked unit as stopped; a running one is not.
    world.manager.is_inactive = lambda unit: unit not in running

    def unexpected(**kwargs):
        raise ValueError("synthetic")

    monkeypatch.setattr(activated, "_run_once", unexpected)
    with pytest.raises(ValueError):
        _locked(world)
    assert line in capsys.readouterr().err.splitlines()
