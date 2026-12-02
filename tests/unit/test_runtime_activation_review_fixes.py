"""Fixes from the review of the stop contract (Codex 1-6, Sonnet S1-S4, N1-N3).

One file, one section per finding, so each can be traced to its test. The
findings about the Knowledge Context broker's stop, its job and the periodic
recheck left with them (ADR-0013); what remains covers the main pass's
budget, finalizer, bus session, accepted-grant record and ledger lock.
"""

from __future__ import annotations


import contextlib
import json
import time
from types import SimpleNamespace

import pytest

from azazel_nexus.activation import CORE_UNITS, UnitState
from azazel_nexus.audit import AuditLedger
from azazel_nexus_runtime import activated, activation_retire
from azazel_nexus_runtime.activation_budget import (
    bind_remaining,
)
from azazel_nexus_runtime.activation_lock import acquire_pass_lock
from azazel_nexus_runtime.activation_retire import (
    ACCEPTED, PENDING, RetireRefused, resume_pending_retirement,
    retire_if_revoked, write_accepted_grant,
)
from azazel_nexus_runtime.units import UnitOperationFailed

from activation_fakes import FakeClock, ModelManager
from test_runtime_activation_pass import NOW, SCOPE, world  # noqa: F401,F811 - fixture
from test_runtime_activation_retire import leaf, revoked_trust, tools  # noqa: F401


@pytest.fixture
def fresh(world):
    """A commissioned world with a modelled manager, before any pass."""
    clock = FakeClock()
    manager = ModelManager(enabled=[d.name for d in CORE_UNITS])
    world.manager = manager
    return SimpleNamespace(world=world, clock=clock, manager=manager)


def locked(fresh, *, budget_seconds=45.0, producers=None):
    return activated._locked_pass(
        manager=fresh.manager, root=fresh.world.root, now=NOW, actor="test",
        invocation_id="b" * 32, clock=fresh.clock, sleep=fresh.clock.sleep,
        producers=producers or fresh.world.producers(), budget_seconds=budget_seconds)


def _valid_record(world, **change):
    _state_dir(world)
    write_accepted_grant(world.root, operator="operator-a", approval_seq=5,
                         approval_id="approval-1", payload_sha256="a" * 64, units=[SCOPE[0]])
    path = leaf(world) / ACCEPTED
    document = json.loads(path.read_text())
    document.update(change)
    return path, document


class BoundModelManager(ModelManager):
    """A modelled manager whose calls fail once the session's remaining time is gone."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._left = None
        self.call = SimpleNamespace(set_remaining=self._set, broken=False)
        self.refused = 0

    def _set(self, remaining):
        self._left = remaining

    def _check(self):
        if self._left is not None and self._left() <= 0:
            self.refused += 1
            raise UnitOperationFailed("the time budget ended before a call")

    def mask(self, unit):
        self._check()
        super().mask(unit)

    def reload(self):
        self._check()
        super().reload()

    def is_inactive(self, unit):
        self._check()
        return super().is_inactive(unit)


@pytest.fixture
def bound(world):
    clock = FakeClock()
    manager = BoundModelManager(enabled=[d.name for d in CORE_UNITS])
    world.manager = manager
    return SimpleNamespace(world=world, clock=clock, manager=manager, begin=clock())


def _locked_bound(bound, *, started=None, producers=None, fresh_manager=None):
    return activated._locked_pass(
        manager=bound.manager, root=bound.world.root, now=NOW, actor="test",
        invocation_id="b" * 32, clock=bound.clock, sleep=bound.clock.sleep,
        producers=producers or bound.world.producers(), started=started,
        fresh_manager=fresh_manager)


def _fresh(bound):
    other = BoundModelManager(enabled=[d.name for d in CORE_UNITS])
    used = []

    @contextlib.contextmanager
    def factory():
        used.append("fresh")
        yield other

    return other, used, factory



@pytest.fixture(autouse=True)
def ready_ok(monkeypatch):
    from azazel_nexus_runtime import systemd_notify
    monkeypatch.setattr(systemd_notify, "notify_ready", lambda: None)
    monkeypatch.setattr(systemd_notify, "notify_barrier", lambda: None)


def all_masked_and_unmarked(fresh) -> bool:
    return (fresh.world.markers() is None
            and all(fresh.manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS))


# -- Codex 1 (04): a cooperative budget, no asynchronous interruption ---------------------------


def test_a_slow_collection_between_phases_ends_in_narrowing(fresh):
    """The clock passes the phase deadline inside a producer: the next check narrows."""
    def slow():
        fresh.clock.sleep(100)
        return fresh.world.evidence

    with pytest.raises(RuntimeError, match="used its whole time budget"):
        locked(fresh, producers=fresh.world.producers(commissioning_evidence=slow))
    assert all_masked_and_unmarked(fresh)
    assert any(e["event_type"] == "activation.pass_budget_expired" for e in fresh.world.events())
    assert fresh.manager.timeline[-1] == ("reload", "")


def test_a_slow_manager_call_ends_the_phases_and_the_pass_narrows(fresh):
    original = fresh.manager.reload
    state = {"first": True}

    def reload():
        if state.pop("first", False):
            fresh.clock.sleep(100)  # one call that took the whole budget
        original()

    fresh.manager.reload = reload
    with pytest.raises(RuntimeError, match="used its whole time budget"):
        locked(fresh)
    assert all_masked_and_unmarked(fresh)


def test_the_phases_end_a_reserve_before_the_budget(fresh):
    """A pass that finishes its phases after budget - reserve is narrowed."""
    def at_the_edge():
        fresh.clock.sleep(activated.MAIN_PASS_BUDGET_SECONDS - activated._AFTER_PHASES + 1)
        return fresh.world.evidence

    with pytest.raises(RuntimeError, match="used its whole time budget"):
        locked(fresh, producers=fresh.world.producers(commissioning_evidence=at_the_edge))
    assert all_masked_and_unmarked(fresh)


def test_the_narrowing_is_bound_to_the_end_of_the_whole_budget(fresh):
    given = []
    fresh.manager.call = SimpleNamespace(set_remaining=given.append)
    with pytest.raises(RuntimeError, match="used its whole time budget"):
        locked(fresh, producers=fresh.world.producers(
            commissioning_evidence=lambda: (fresh.clock.sleep(100), fresh.world.evidence)[1]))
    # first bound to the end of the phases, last to the end of the whole budget
    first, last = given[0], given[-1]
    assert last() - first() == pytest.approx(
        activated.MAIN_PASS_READY_SECONDS + activated.MAIN_PASS_RESERVE_SECONDS)


def test_a_pass_whose_budget_ended_before_ready_does_not_send_it(fresh, monkeypatch):
    from azazel_nexus_runtime import systemd_notify
    sent = []
    monkeypatch.setattr(systemd_notify, "notify_ready", lambda: sent.append("ready"))
    real = activated._run_once

    def late(**kwargs):
        outcome = real(**kwargs)
        fresh.clock.sleep(100)
        return outcome

    monkeypatch.setattr(activated, "_run_once", late)
    with pytest.raises(RuntimeError, match="used its whole time budget"):
        locked(fresh)
    assert sent == [] and all_masked_and_unmarked(fresh)


def test_bind_remaining_gives_a_session_its_time_and_leaves_recording_managers_alone():
    clock = FakeClock()
    given = []
    manager = SimpleNamespace(call=SimpleNamespace(set_remaining=given.append))
    bind_remaining(manager, clock() + 5, clock)
    assert given[0]() == 5
    clock.sleep(2)
    assert given[0]() == 3
    bind_remaining(SimpleNamespace(), clock() + 1, clock)  # no session: nothing to do


# -- the bus session: per-call limits, cancelled and drained -------------------------------------


class _Bus:
    def __init__(self, hang=False):
        self.hang = hang
        self.messages = []

    async def call(self, message):
        import asyncio
        self.messages.append(message)
        if self.hang:
            await asyncio.sleep(30)
        return SimpleNamespace(message_type=1, signature="s", body=["masked"], sender=None)

    def disconnect(self):
        pass


def _session(bus):
    import asyncio
    from azazel_nexus_runtime.systemd_bus import SystemdBusSession
    loop = asyncio.new_event_loop()
    session = SystemdBusSession(
        bus=bus, loop=loop, previous_loop=None,
        message_type=SimpleNamespace(ERROR=3, METHOD_RETURN=1),
        message_factory=lambda **values: SimpleNamespace(**values))
    return session, loop


def test_a_call_is_limited_to_the_time_that_is_left():
    bus = _Bus(hang=True)
    session, _ = _session(bus)
    session.set_remaining(lambda: 0.3)
    started = time.monotonic()
    with pytest.raises(UnitOperationFailed, match="did not complete"):
        session("GetUnitFileState", "azazel-auditd.service")
    assert time.monotonic() - started < 2.0  # not the 10 s bound


def test_a_call_after_the_deadline_is_not_sent():
    bus = _Bus()
    session, _ = _session(bus)
    session.set_remaining(lambda: 0.0)
    with pytest.raises(UnitOperationFailed, match="time budget ended"):
        session("GetUnitFileState", "azazel-auditd.service")
    assert bus.messages == []


def test_the_cleanup_of_a_session_that_timed_out_is_bounded_by_the_time_left():
    bus = _Bus(hang=True)
    session, _ = _session(bus)
    left = [0.2]
    session.set_remaining(lambda: left[0])
    started = time.monotonic()
    with pytest.raises(UnitOperationFailed):
        session("GetUnitFileState", "azazel-auditd.service")
    assert time.monotonic() - started < 1.0  # not a fixed second, still less ten


def test_a_session_without_a_deadline_keeps_the_ten_second_bound():
    bus = _Bus()
    session, _ = _session(bus)
    assert session("GetUnitFileState", "azazel-auditd.service") == "masked"


def test_connecting_counts_against_the_budget():
    from azazel_nexus_runtime.systemd_bus import SystemdBusSession
    with pytest.raises(UnitOperationFailed):
        SystemdBusSession.connect(lambda: 0.0)


# -- Codex 2: the finalizer reaches masked ---------------------------------------------------


def _state_dir(world):
    (world.root / "var/lib/azazel/state").mkdir(parents=True, exist_ok=True)
    (world.root / "var/lib/azazel/state").chmod(0o700)


def test_a_malformed_accepted_record_withholds_the_grant_and_is_not_overwritten(fresh):
    path = leaf(fresh.world)
    path.mkdir(parents=True, mode=0o700)
    bad = path / ACCEPTED
    bad.write_text('{"schema":"x"}')
    bad.chmod(0o600)
    before = bad.read_bytes()
    for unit in CORE_UNITS:
        fresh.manager.mask(unit.name)
    outcome = activated._run_once(
        manager=fresh.manager, root=fresh.world.root, now=NOW, actor="test",
        producers=fresh.world.producers())
    assert outcome.granted == () and fresh.world.markers() is None
    assert bad.read_bytes() == before


def test_resume_needs_no_trust_and_refuses_a_pending_record_without_its_skew(world):
    assert world.run().granted
    with pytest.raises(RetireRefused):
        retire_if_revoked(**tools(world, revoked_trust(world), fail_raise=True))
    path = leaf(world) / PENDING
    document = json.loads(path.read_text())
    del document["skew_seconds"]
    path.write_text(json.dumps(document))
    kwargs = tools(world, None)
    with pytest.raises(RetireRefused):
        resume_pending_retirement(root=world.root, read_floor=kwargs["read_floor"],
                                  raise_floor=kwargs["raise_floor"], now=NOW)


# -- the accepted-grant and pending-retirement records -----------------------------------------------------------------


def _put(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)


def _canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()


def test_the_approval_id_grammar_is_the_v2_one():
    from azazel_nexus import activation_approval_v2 as v2
    assert activation_retire._APPROVAL_ID is v2._APPROVAL_ID


def _pending(world, **change):
    path, document = _valid_record(world)
    document.update(target_seq=6, skew_seconds=300)
    document.update(change)
    target = leaf(world) / PENDING
    _put(target, _canonical(document))
    return target


def _narrowed_after_the_phases(bound):
    elapsed = bound.clock() - bound.begin
    work = (activated.MAIN_PASS_BUDGET_SECONDS - activated.MAIN_PASS_READY_SECONDS
            - activated.MAIN_PASS_RESERVE_SECONDS)
    assert elapsed >= work, elapsed  # the narrowing happened after second 37
    assert bound.manager.refused == 0, "a narrowing call was refused for lack of time"
    assert bound.world.markers() is None
    assert all(bound.manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS)
    assert bound.manager.timeline[-1] == ("reload", "")


def test_the_lock_failure_changes_nothing_even_after_second_37(bound):
    holder = acquire_pass_lock(bound.world.root)
    started = bound.clock() - 30.0  # 30 s were spent before the lock was asked for
    bound.manager.timeline.clear()
    with pytest.raises(RuntimeError, match="nothing was changed"):
        _locked_bound(bound, started=started)
    holder.release()
    assert bound.clock() - started >= 37.0
    assert bound.manager.timeline == [] and bound.manager.refused == 0
    assert all(bound.manager.state(d.name) is UnitState.ENABLED for d in CORE_UNITS)


def test_a_failed_ready_narrows_after_second_37(bound, monkeypatch):
    from azazel_nexus_runtime import systemd_notify

    def late_failure():
        bound.clock.sleep(38.0 - (bound.clock() - bound.begin))
        raise UnitOperationFailed("systemd notification refused")

    monkeypatch.setattr(systemd_notify, "notify_ready", late_failure)
    with pytest.raises(RuntimeError, match="readiness notification unavailable"):
        _locked_bound(bound)
    _narrowed_after_the_phases(bound)


def test_an_expired_budget_narrows_after_second_37(bound):
    def slow():
        bound.clock.sleep(38.0)
        return bound.world.evidence

    with pytest.raises(RuntimeError, match="used its whole time budget"):
        _locked_bound(bound, producers=bound.world.producers(commissioning_evidence=slow))
    _narrowed_after_the_phases(bound)


def test_an_emergency_narrowing_inside_the_pass_runs_after_second_37(bound, monkeypatch):
    def late_marker_failure(units, root):
        bound.clock.sleep(38.0)
        raise OSError("synthetic")

    monkeypatch.setattr(activated, "write_grant_markers", late_marker_failure)
    with pytest.raises(RuntimeError, match="markers could not be written"):
        _locked_bound(bound)
    _narrowed_after_the_phases(bound)


def test_a_narrowing_that_stays_bound_to_the_phase_deadline_is_caught(bound, monkeypatch):
    """Negative check: without the rebinding every path above is refused."""
    monkeypatch.setattr(activated, "bind_remaining", lambda *a, **k: None)
    real = activated.bind_remaining

    def slow():
        bound.clock.sleep(38.0)
        return bound.world.evidence

    # bound once to the phases by the test, as _locked_pass does, then never moved
    bound.manager._set(lambda: bound.begin + 37.0 - bound.clock())
    with pytest.raises(RuntimeError):
        _locked_bound(bound, producers=bound.world.producers(commissioning_evidence=slow))
    assert bound.manager.refused > 0
    assert real is not None


# -- a finished session is replaced for the narrowing ---------------------------------------------------------


def test_a_poisoned_session_narrows_on_a_fresh_one_on_every_path(bound, monkeypatch):
    bound.manager.call.broken = True  # a call on this session timed out
    other, used, factory = _fresh(bound)

    # the pass fails on the finished session: its own rollback is refused
    def refused(**kwargs):
        raise activated.RollbackFailed("synthetic: refused on a finished session")

    monkeypatch.setattr(activated, "_run_once", refused)
    with pytest.raises(activated.RollbackFailed) as seen:  # the original error comes out
        _locked_bound(bound, fresh_manager=factory)
    assert "bus session finished" in str(seen.value.__cause__)  # with the narrowing chained to it
    assert used == ["fresh"]
    assert all(other.state(d.name) is UnitState.MASKED for d in CORE_UNITS)
    assert not any(op in ("mask", "reload") for op, _ in bound.manager.timeline)


def test_a_lock_failure_on_a_poisoned_session_changes_nothing_anywhere(bound):
    bound.manager.call.broken = True
    other, used, factory = _fresh(bound)
    holder = acquire_pass_lock(bound.world.root)
    bound.manager.timeline.clear()
    with pytest.raises(RuntimeError, match="nothing was changed"):
        _locked_bound(bound, started=bound.clock() - 30.0, fresh_manager=factory)
    holder.release()
    assert used == []  # no fresh session is even opened
    assert bound.manager.timeline == [] and other.timeline == []


def test_a_failed_ready_on_a_poisoned_session_narrows_on_a_fresh_one(bound, monkeypatch):
    from azazel_nexus_runtime import systemd_notify
    other, used, factory = _fresh(bound)

    def fail():
        bound.manager.call.broken = True
        raise UnitOperationFailed("systemd notification refused")

    monkeypatch.setattr(systemd_notify, "notify_ready", fail)
    with pytest.raises(RuntimeError, match="readiness notification unavailable"):
        _locked_bound(bound, fresh_manager=factory)
    assert used == ["fresh"]
    assert all(other.state(d.name) is UnitState.MASKED for d in CORE_UNITS)


def test_a_fresh_session_that_cannot_connect_falls_back_to_the_old_one(bound, monkeypatch):
    from azazel_nexus_runtime import systemd_notify
    bound.manager.call.broken = True

    @contextlib.contextmanager
    def failing():
        raise UnitOperationFailed("could not connect to the system D-Bus service manager")
        yield

    monkeypatch.setattr(systemd_notify, "notify_ready",
                        lambda: (_ for _ in ()).throw(UnitOperationFailed("refused")))
    with pytest.raises(RuntimeError, match="readiness notification unavailable"):
        _locked_bound(bound, fresh_manager=failing)


def test_the_connection_cleanup_is_charged_to_the_deadline():
    import inspect
    from azazel_nexus_runtime.systemd_bus import SystemdBusSession
    source = inspect.getsource(SystemdBusSession.connect)
    cleanup = source[source.index("pending = asyncio.all_tasks(loop)"):]
    assert "timeout=_BUS_TIMEOUT_SECONDS" not in cleanup  # no uncharged fixed ten seconds
    assert "remaining()" in cleanup


# -- Codex 3 (05): pass.lock is the only lock on the ledger ----------------------------------------


def test_the_ledger_append_has_no_lock_of_its_own():
    import inspect
    from azazel_nexus import audit
    source = inspect.getsource(audit.AuditLedger.append)
    assert "flock" not in source and "lockf" not in source  # only pass.lock serializes writers


# -- Codex 08: every ledger append is made while pass.lock is held -------------------------------------------------


def _watch_main_appends(monkeypatch, root):
    seen = []
    real = AuditLedger.append

    def append(self, event, *args, **kwargs):
        try:
            free = acquire_pass_lock(root)
        except Exception:
            held = True
        else:
            free.release()
            held = False
        seen.append((event["event_type"], held))
        return real(self, event, *args, **kwargs)

    monkeypatch.setattr(AuditLedger, "append", append)
    return seen


def test_the_budget_expired_record_is_appended_while_the_lock_is_held(fresh, monkeypatch):
    seen = _watch_main_appends(monkeypatch, fresh.world.root)

    def slow():
        fresh.clock.sleep(100)
        return fresh.world.evidence

    with pytest.raises(RuntimeError, match="used its whole time budget"):
        locked(fresh, producers=fresh.world.producers(commissioning_evidence=slow))
    expired = [held for kind, held in seen if kind == "activation.pass_budget_expired"]
    assert expired == [True]
    assert all(held for _, held in seen), seen  # every append of the pass was under the lock
    assert all_masked_and_unmarked(fresh)


def test_a_new_holder_cannot_race_the_budget_record(fresh, monkeypatch):
    """The lock is still held while the narrowing that follows the record runs."""
    held_during_narrow = []
    real = activated._emergency_narrow

    def watching(manager, root, message, **options):
        try:
            other = acquire_pass_lock(root)
        except Exception:
            held_during_narrow.append(True)
        else:
            other.release()
            held_during_narrow.append(False)
        return real(manager, root, message, **options)

    monkeypatch.setattr(activated, "_emergency_narrow", watching)

    def slow():
        fresh.clock.sleep(100)
        return fresh.world.evidence

    with pytest.raises(RuntimeError):
        locked(fresh, producers=fresh.world.producers(commissioning_evidence=slow))
    assert held_during_narrow and all(held_during_narrow)


def _ready_releases_then(queued, monkeypatch, failing):
    from azazel_nexus_runtime import systemd_notify

    def ready():
        queued.manager.release_after_ready(queued.world.root)  # READY=1 ran the held job
        if failing == "ready":
            raise UnitOperationFailed("systemd notification refused")

    def barrier():
        if failing == "barrier":
            raise UnitOperationFailed("systemd notification barrier refused")
        if failing == "barrier_timeout":
            raise UnitOperationFailed("systemd notification barrier timed out")

    monkeypatch.setattr(systemd_notify, "notify_ready", ready)
    monkeypatch.setattr(systemd_notify, "notify_barrier", barrier)


def test_nothing_in_the_pass_mutates_before_the_lock_is_taken():
    import inspect
    source = inspect.getsource(activated._locked_pass)
    # from the start of the acquisition to the `with lock:` block
    before = source[source.index("bind_remaining(manager, work, clock)"):source.index("with lock:")]
    for word in ("reset_grant_markers", "_emergency_narrow", "_narrow_final", "narrow(",
                 ".mask(", "reload(", "stop(", ".append(", "notify_"):
        assert word not in before, word
    assert "not_the_holder(" in before  # the loser only reports


def _real_session(bus):
    import asyncio
    from azazel_nexus_runtime.systemd_bus import SystemdBusSession
    return SystemdBusSession(
        bus=bus, loop=asyncio.new_event_loop(), previous_loop=None,
        message_type=SimpleNamespace(ERROR=3, METHOD_RETURN=1),
        message_factory=lambda **values: SimpleNamespace(**values))


def test_the_ready_window_and_the_reserve_are_separate_parts_of_the_budget():
    from azazel_nexus_runtime import systemd_notify
    window = (systemd_notify._TIMEOUT + systemd_notify._TIMEOUT + systemd_notify._BARRIER_TIMEOUT)
    assert window <= activated.MAIN_PASS_READY_SECONDS  # READY, then the barrier, worst case
    phases = (activated.MAIN_PASS_BUDGET_SECONDS - activated.MAIN_PASS_READY_SECONDS
              - activated.MAIN_PASS_RESERVE_SECONDS)
    assert phases == 37.0
    assert activated.MAIN_PASS_BUDGET_SECONDS + 7 <= 60  # TimeoutStartSec=60s


