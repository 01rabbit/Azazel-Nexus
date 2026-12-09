"""Real in-process producer -> persisted, verified chain; no transport at all.

There is no AI route: the remote route left with ADR-0014 (PR3b) and the
local route with ADR-0016 (PR4). Every request is answered by the
deterministic handoff, which calls no model, and the router records why.
"""

import ast
import re
from pathlib import Path

import pytest
from azazel_nexus_runtime import mio_router, runtime_paths

from azazel_nexus.audit import AuditLedger, AuditUnavailable
from azazel_nexus.mio_profile import MioProfile
from azazel_nexus.route_ledger import RouteChain
from azazel_nexus.route_selection import RequestOutcome, TerminalEvent
from azazel_nexus.routing import Route
from azazel_nexus.sanitizer import PrivacyClass

NOW = '2026-07-06T12:00:00+00:00'


@pytest.fixture
def router(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime_paths, 'ROOT', tmp_path)
    return mio_router.MioRouter(clock=lambda: NOW)


def invoke(router, *, privacy_class=PrivacyClass.P1_SANITIZED, **extra):
    return router.handle(profile=MioProfile.FASTEST_PERMITTED, privacy_class=privacy_class,
                         deadline_ms=1000, **extra)


def events(router):
    # The whole retained chain, so a run across UTC midnight still verifies.
    ledger = RouteChain(router.ledger.directory)
    ledger.verify()
    for entry in ledger:
        if entry.event['event_type'] == 'mio.route.terminal':
            TerminalEvent(entry.event['terminal_event'])
    return [entry.event for entry in ledger]


def test_the_router_has_no_provider():
    router_args = mio_router.MioRouter.__init__.__code__.co_varnames
    handle_args = mio_router.MioRouter.handle.__code__.co_varnames
    for name in ('remote', 'local', 'local_request', 'local_admitted', 'predictions'):
        assert name not in router_args and name not in handle_args, name
    for name in ('MAX_AI_ATTEMPTS', 'MIN_AI_ATTEMPT_MS', 'RemoteInferenceService'):
        assert not hasattr(mio_router, name), name


@pytest.mark.parametrize('privacy_class', list(PrivacyClass))
def test_every_request_is_handed_off_and_recorded(router, privacy_class):
    result = invoke(router, privacy_class=privacy_class)
    recorded = events(router)
    assert result.route is Route.DETERMINISTIC_HANDOFF
    assert result.selection.permitted == (Route.DETERMINISTIC_HANDOFF,)
    assert result.ai_attempts == 0 and result.failures == ()
    assert result.reply == {'outcome': 'handoff'}
    assert [e['event_type'] for e in recorded] == [
        'mio.route.selected', 'mio.route.handoff', 'mio.route.terminal']
    handoff = recorded[1]
    assert handoff['cause'] == 'selected' and handoff['ai_attempts'] == 0
    assert handoff['failures'] == []
    terminal = recorded[2]
    assert terminal['route'] == Route.DETERMINISTIC_HANDOFF.value
    assert result.outcome is RequestOutcome(terminal['outcome'])
    assert not any(e.get('route') in ('local', 'remote') for e in recorded)


def test_an_entry_deadline_measured_earlier_is_the_one_used(router):
    clock = [100.0]
    router._monotonic = lambda: clock[0]
    result = router.handle(profile=MioProfile.CORE, privacy_class=PrivacyClass.P0_PUBLIC,
                           deadline_ms=1000, deadline_at=100.25)
    selected = next(e for e in events(router) if e['event_type'] == 'mio.route.selected')
    assert result.route is Route.DETERMINISTIC_HANDOFF
    assert selected['route'] == Route.DETERMINISTIC_HANDOFF.value


def test_unwritable_ledger_returns_no_decision(router, tmp_path):
    blocked = tmp_path / 'blocked'
    blocked.write_text('file, not directory')
    router.ledger = AuditLedger(blocked / 'route.jsonl')
    with pytest.raises(AuditUnavailable):
        invoke(router)


def test_terminal_audit_failure_propagates(router, monkeypatch):
    append = router.ledger.append

    def record(event, **kwargs):
        if event['event_type'] == 'mio.route.terminal':
            raise AuditUnavailable('fixture terminal append failure')
        return append(event, **kwargs)

    monkeypatch.setattr(router.ledger, 'append', record)
    with pytest.raises(AuditUnavailable):
        invoke(router)


@pytest.mark.parametrize(('reply', 'expected'), [
    ({'outcome': 'handoff'}, TerminalEvent.FAILED),
    ({'outcome': 'not_advice'}, TerminalEvent.NOT_ADVICE),
    ({'outcome': 'interrupted'}, TerminalEvent.FAILED),
    ({'outcome': 'timed_out'}, TerminalEvent.TIMED_OUT),
])
def test_terminal_mapping_never_promotes_non_advice(reply, expected):
    assert mio_router.terminal_for(reply) is expected


def test_the_router_and_entry_import_no_edge_module():
    """Edge detection, decision and evidence are not inputs of this path."""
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
