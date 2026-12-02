"""One deadline per request, and a deterministic end when no AI answers.

Every boundary here runs on an injected monotonic clock: a provider "takes"
time by advancing it, so each case is reproducible and nothing sleeps. The
route chain is the real persisted, verified one.

Local is the one AI route: the remote inference transport was removed
(ADR-0014), so a request makes at most one AI attempt and no fallback ever
reaches another provider.
"""

from types import SimpleNamespace

import pytest
from azazel_nexus_runtime import mio_router, runtime_paths

from azazel_nexus.mio_profile import MioProfile
from azazel_nexus.remote_trust import Exclusion, RemoteAdmission
from azazel_nexus.route_evidence import Prediction
from azazel_nexus.route_ledger import RouteChain
from azazel_nexus.route_selection import RequestOutcome, TerminalEvent
from azazel_nexus.routing import Route
from azazel_nexus.sanitizer import PrivacyClass

INFER = SimpleNamespace(name="mio.local.infer")
#: A binary-exact start, so millisecond arithmetic is exact in the asserts.
START = 1024.0


class Clock:
    def __init__(self, now=START):
        self.now = now

    def __call__(self):
        return self.now


class Provider:
    """A provider that spends `cost` seconds and then gives `reply`."""

    def __init__(self, clock, name, reply, cost=0.0):
        self.clock, self.name, self.reply, self.cost = clock, name, reply, cost
        self.calls = []

    def handle(self, request, audit=None):
        self.calls.append(request)
        self.clock.now += self.cost
        return dict(self.reply)


def router(tmp_path, monkeypatch, clock, *, local):
    monkeypatch.setattr(runtime_paths, "ROOT", tmp_path)
    return mio_router.MioRouter(local=local, clock=lambda: "2026-10-28T00:00:00Z",
                                monotonic=clock)


def local_request(deadline_ms):
    return SimpleNamespace(verb=INFER, arguments={"deadline_ms": deadline_ms}, payload={})


def invoke(target, *, deadline_ms=1000, deadline_at=None, **extra):
    return target.handle(
        local_request=local_request(deadline_ms),
        profile=MioProfile.FASTEST_PERMITTED,
        privacy_class=PrivacyClass.P1_SANITIZED,
        remote=RemoteAdmission(False, Exclusion.CONSENT, "fixture: no opt-in"),
        local_admitted=True,
        local_refusal="fixture local admitted",
        predictions={
            route: Prediction(route.value, True, ms, 10, 10, False, "fixture observations")
            for route, ms in [(Route.LOCAL, 20), (Route.REMOTE, 10)]
        },
        deadline_ms=deadline_ms,
        deadline_at=deadline_at,
        **extra,
    )


def events(target):
    chain = RouteChain(target.ledger.directory)
    chain.verify()
    return [item.event for item in chain]


FAILED = {"outcome": "failed", "refusal": "local_unavailable"}
ADVISORY = {"outcome": "advisory", "refusal": None}


def test_the_attempt_takes_the_reserve_out(tmp_path, monkeypatch):
    clock = Clock()
    local = Provider(clock, "local", ADVISORY, cost=0.0)
    target = router(tmp_path, monkeypatch, clock, local=local)
    result = invoke(target, deadline_ms=1000)
    assert result.outcome is RequestOutcome.ANSWERED and result.route is Route.LOCAL
    assert local.calls[0].arguments["deadline_ms"] == 1000 - mio_router.HANDOFF_RESERVE_MS


def test_an_entry_deadline_measured_earlier_is_the_one_used(tmp_path, monkeypatch):
    clock = Clock()
    local = Provider(clock, "local", ADVISORY)
    target = router(tmp_path, monkeypatch, clock, local=local)
    # The entry started measuring 250 ms ago; the router does not restart it.
    invoke(target, deadline_ms=1000, deadline_at=START + 0.75)
    assert local.calls[0].arguments["deadline_ms"] == 750 - mio_router.HANDOFF_RESERVE_MS
    selected = next(e for e in events(target) if e["event_type"] == "mio.route.selected")
    local_reading = next(c for c in selected["candidates"] if c["candidate"] == "local")
    assert "750 ms deadline" in local_reading["reason"]


def test_no_attempt_at_all_when_the_deadline_has_passed(tmp_path, monkeypatch):
    clock = Clock()
    local = Provider(clock, "local", ADVISORY)
    target = router(tmp_path, monkeypatch, clock, local=local)
    result = invoke(target, deadline_ms=1000, deadline_at=START)
    assert local.calls == []
    assert result.route is Route.DETERMINISTIC_HANDOFF and result.ai_attempts == 0
    # With no time left, selection itself finds nothing predictable inside it.
    assert result.selection.route is Route.DETERMINISTIC_HANDOFF
    handoff = next(e for e in events(target) if e["event_type"] == "mio.route.handoff")
    assert handoff["ai_attempts"] == 0 and handoff["failures"] == []


@pytest.mark.parametrize("cost", [1.0, 1.2])
def test_an_answer_at_or_after_the_deadline_is_never_success(tmp_path, monkeypatch, cost):
    clock = Clock()
    local = Provider(clock, "local", ADVISORY, cost=cost)
    target = router(tmp_path, monkeypatch, clock, local=local)
    result = invoke(target, deadline_ms=1000)
    assert result.outcome is not RequestOutcome.ANSWERED
    assert result.route is Route.DETERMINISTIC_HANDOFF
    recorded = events(target)
    late = [e for e in recorded if e["event_type"] == "mio.route.late_reply"]
    assert late == [{"event_type": "mio.route.late_reply", "route": "local",
                     "discarded": True, "occurred_at": "2026-10-28T00:00:00Z"}]
    terminal = next(e for e in recorded if e["event_type"] == "mio.route.terminal"
                    and e["route"] == "local")
    assert terminal["terminal_event"] == TerminalEvent.TIMED_OUT.value
    assert not any(e.get("outcome") == "answered" for e in recorded)


def test_an_answer_just_inside_the_deadline_is_accepted(tmp_path, monkeypatch):
    clock = Clock()
    local = Provider(clock, "local", ADVISORY, cost=0.999)
    target = router(tmp_path, monkeypatch, clock, local=local)
    assert invoke(target, deadline_ms=1000).outcome is RequestOutcome.ANSWERED


def test_a_failed_local_attempt_is_the_only_one_then_the_deterministic_step_runs(
        tmp_path, monkeypatch):
    clock = Clock()
    local = Provider(clock, "local", FAILED, cost=0.1)
    target = router(tmp_path, monkeypatch, clock, local=local)
    result = invoke(target, deadline_ms=5000)
    assert len(local.calls) == 1
    assert result.route is Route.DETERMINISTIC_HANDOFF
    assert result.ai_attempts == 1
    assert [f["route"] for f in result.failures] == ["local"]
    recorded = events(target)
    assert not any(e["event_type"].startswith("mio.remote.") for e in recorded)
    handoff = next(e for e in recorded if e["event_type"] == "mio.route.handoff")
    assert handoff["ai_attempts"] == 1


def test_the_terminal_step_calls_no_provider(tmp_path, monkeypatch):
    clock = Clock()
    local = Provider(clock, "local", FAILED)
    target = router(tmp_path, monkeypatch, clock, local=local)
    calls_before = []

    def handoff(*args, **kwargs):
        calls_before.append(len(local.calls))
        local.handle = lambda *a, **kw: pytest.fail("AI after the handoff")
        return original(*args, **kwargs)

    original = target._handoff
    monkeypatch.setattr(target, "_handoff", handoff)
    result = invoke(target, deadline_ms=5000)
    assert calls_before == [1]
    assert result.route is Route.DETERMINISTIC_HANDOFF


def test_the_router_and_entry_import_no_edge_module():
    """Edge detection, decision and evidence are not inputs of this path."""
    import ast
    import re
    from pathlib import Path

    from azazel_nexus_runtime import mio_entryd, mio_referenced

    for module in (mio_router, mio_entryd, mio_referenced):
        tree = ast.parse(Path(module.__file__).read_text())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                names.add(node.module or "")
            elif isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
        edge = {name for name in names if re.search(r"(^|\.)edge", name)}
        assert not edge, (module.__name__, edge)
