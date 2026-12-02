"""Real in-process producer -> persisted, verified chain; no transport at all.

The remote inference transport was removed (ADR-0014). The router still takes a
remote admission for the selection record; nothing it does can send.
"""

from types import SimpleNamespace

import pytest
from azazel_nexus_runtime import mio_router, runtime_paths
from azazel_nexus_runtime.mio_locald import LocalRuntimeService

from azazel_nexus import model_runtime
from azazel_nexus.audit import AuditLedger, AuditUnavailable
from azazel_nexus.core_reserve import CoreReserve
from azazel_nexus.mio_profile import MioProfile
from azazel_nexus.remote_trust import Exclusion, RemoteAdmission
from azazel_nexus.resource_profile import ResourceProfile
from azazel_nexus.route_evidence import Prediction
from azazel_nexus.route_ledger import RouteChain
from azazel_nexus.route_selection import RequestOutcome, TerminalEvent
from azazel_nexus.routing import Route
from azazel_nexus.sanitizer import PrivacyClass

NOW = '2026-07-06T12:00:00+00:00'
NOT_PERMITTED = RemoteAdmission(False, Exclusion.CONSENT, 'fixture: no opt-in')
#: What no caller can produce any more; used to show the router still sends nothing.
FORCED = RemoteAdmission(True, None, 'fixture permitted')


@pytest.fixture
def setup_router(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime_paths, 'ROOT', tmp_path)
    calls = []

    def make():
        return mio_router.MioRouter(local=LocalRuntimeService(), clock=lambda: NOW), calls

    return make


def invoke(router, *, local=False, privacy_class=PrivacyClass.P1_SANITIZED,
           local_admitted=True, remote=NOT_PERMITTED, **extra):
    return router.handle(
        local_request=SimpleNamespace(arguments={'model_id': 'test-model', 'runtime_id': 'fixture'}),
        profile=MioProfile.FASTEST_PERMITTED,
        privacy_class=privacy_class,
        remote=remote,
        local_admitted=local_admitted,
        local_refusal='fixture local admitted' if local_admitted else 'fixture local not admitted',
        predictions={
            route: Prediction(route.value, True, ms, 10, 10, False, 'fixture observations')
            for route, ms in [(Route.LOCAL, 1 if local else 20), (Route.REMOTE, 10)]
        },
        deadline_ms=1000,
        **extra,
    )


def local_terminal(recorded):
    return next(e for e in recorded if e['event_type'] == 'mio.route.terminal'
                and e['route'] == Route.LOCAL.value)


def events(router):
    # The whole retained chain, so a run across UTC midnight still verifies.
    ledger = RouteChain(router.ledger.directory)
    ledger.verify()
    for entry in ledger:
        if entry.event['event_type'] == 'mio.route.terminal':
            TerminalEvent(entry.event['terminal_event'])
    return [entry.event for entry in ledger]


def test_the_router_has_no_remote_service():
    router_args = mio_router.MioRouter.__init__.__code__.co_varnames
    assert 'remote' not in router_args
    assert not hasattr(mio_router, 'RemoteInferenceService')


def test_local_selected_records_real_readiness_without_claiming_an_answer(
    setup_router, tmp_path, monkeypatch,
):
    monkeypatch.setattr(model_runtime, 'RUNTIMES', {
        'fixture': model_runtime.RuntimeBinary(
            runtime_id='fixture', executable='/usr/libexec/azazel/az-runtime',
            version='1', digest='sha256:' + '0' * 64,
            argv=('/usr/libexec/azazel/az-runtime',),
        ),
    })
    (tmp_path / 'test-model.model').write_bytes(b'GGUF' + b'\x00' * 4096)
    reserve = CoreReserve(
        profile=ResourceProfile.STANDARD, reserve_mib=512,
        host_digest='sha256:' + '0' * 64, harness_version='fixture',
        sample_count=64, duration_seconds=3600,
    )
    router, calls = setup_router()
    router._local = LocalRuntimeService(
        staging=tmp_path, reserve=reserve, admitted=lambda model_id: True,
    )
    result = invoke(router, local=True)
    recorded = events(router)
    assert result.selection.route is Route.LOCAL
    assert recorded[0]['candidates'][0]['reason']
    assert any(e['event_type'] == 'mio.local.readiness' and e['readiness'] == 'ready' for e in recorded)
    # Readiness is no answer: the request ends in the deterministic handoff,
    # with the local attempt's own terminal record kept.
    assert result.route is Route.DETERMINISTIC_HANDOFF
    assert result.outcome is RequestOutcome.REFUSED
    assert result.ai_attempts == 1
    assert result.failures == ({'route': 'local', 'terminal_event': 'no answer',
                                'refusal': 'local_ready_no_answer'},)
    local = local_terminal(recorded)
    assert local['terminal_event'] == TerminalEvent.NO_ANSWER.value
    assert local['reason'] == 'local_ready_no_answer'
    assert local['fallback_available'] is False
    assert recorded[-1]['route'] == Route.DETERMINISTIC_HANDOFF.value
    assert not any(e['event_type'] == 'mio.route.fallback' for e in recorded)
    assert calls == []



def test_a_remote_admission_that_permits_is_replaced_before_the_selection(setup_router):
    """No caller can permit remote now; the router does not take its word for it."""
    router, calls = setup_router()
    result = invoke(router, local_admitted=False, remote=FORCED)
    recorded = events(router)
    assert Route.REMOTE not in result.selection.permitted
    assert result.selection.route is Route.DETERMINISTIC_HANDOFF
    assert result.ai_attempts == 0 and result.failures == ()
    selected = next(e for e in recorded if e['event_type'] == 'mio.route.selected')
    assert Route.REMOTE.value not in selected['permitted']
    remote = next(c for c in selected['candidates'] if c['candidate'] == Route.REMOTE.value)
    assert remote['disposition'] == 'excluded'
    assert 'removed (ADR-0014)' in remote['reason']
    assert not any(e['event_type'].startswith('mio.remote.') for e in recorded)
    assert not any(e['event_type'] == 'mio.route.terminal' and e['route'] == 'remote'
                   for e in recorded)


@pytest.mark.parametrize('admission', [FORCED, None, 'permitted'])
def test_anything_but_a_non_permitting_admission_is_the_removed_one(admission):
    assert mio_router.MioRouter._without_remote(admission) is mio_router.REMOTE_REMOVED_ADMISSION
    assert mio_router.MioRouter._without_remote(NOT_PERMITTED) is NOT_PERMITTED


def test_a_remote_route_that_reached_the_loop_is_not_started_not_attempted(
        setup_router, monkeypatch):
    """Unreachable through `select`; forced here to pin what the record says."""
    from azazel_nexus.route_selection import Selection

    router, calls = setup_router()
    real = mio_router.select_and_record

    def forced(**kwargs):
        selection = real(**kwargs)
        return Selection(route=Route.REMOTE, reason='fixture: forced',
                         candidates=selection.candidates, profile=selection.profile,
                         privacy_class=selection.privacy_class,
                         permitted=(Route.DETERMINISTIC_HANDOFF, Route.REMOTE))

    monkeypatch.setattr(mio_router, 'select_and_record', forced)
    monkeypatch.setattr(router._local, 'handle', lambda *a, **k: pytest.fail('local called'))
    result = invoke(router)
    recorded = events(router)
    assert result.route is Route.DETERMINISTIC_HANDOFF
    assert result.ai_attempts == 0 and result.failures == ()
    not_started = [e for e in recorded if e['event_type'] == 'mio.route.not_started']
    assert [(e['route'], e['reason']) for e in not_started] == [('remote', 'remote_removed')]
    handoff = next(e for e in recorded if e['event_type'] == 'mio.route.handoff')
    assert handoff['cause'] == 'remote_removed' and handoff['ai_attempts'] == 0
    assert not any(e['event_type'] == 'mio.route.terminal' and e['route'] == 'remote'
                   for e in recorded)


def test_remote_is_never_permitted_and_local_refusal_hands_off(setup_router):
    router, calls = setup_router()
    result = invoke(router, local=True)
    recorded = events(router)
    assert Route.REMOTE not in result.selection.permitted
    assert result.route is Route.DETERMINISTIC_HANDOFF
    assert not any(e['event_type'].startswith('mio.remote.') for e in recorded)


def test_unwritable_ledger_dispatches_nothing(setup_router, monkeypatch, tmp_path):
    router, calls = setup_router()
    blocked = tmp_path / 'blocked'
    blocked.write_text('file, not directory')
    router.ledger = AuditLedger(blocked / 'route.jsonl')
    monkeypatch.setattr(router._local, 'handle', lambda request: pytest.fail('local dispatched'))
    with pytest.raises(AuditUnavailable):
        invoke(router)


@pytest.mark.parametrize(('reply', 'expected'), [
    ({'outcome': 'tls_failed'}, TerminalEvent.TLS_FAILED),
    ({'outcome': 'not_advice'}, TerminalEvent.NOT_ADVICE),
    ({'outcome': 'interrupted'}, TerminalEvent.FAILED),
    ({'outcome': 'not_sent', 'refusal': 'class_not_permitted'}, TerminalEvent.FAILED),
])
def test_terminal_mapping_never_promotes_non_advice(reply, expected):
    assert mio_router.terminal_for(reply) is expected


@pytest.mark.parametrize('privacy_class', [PrivacyClass.P2_MISSION, PrivacyClass.P3_RESTRICTED])
def test_real_local_refusal_hands_off_for_restricted_classes(setup_router, privacy_class):
    router, calls = setup_router()
    result = invoke(router, local=True, privacy_class=privacy_class)
    recorded = events(router)
    assert result.selection.route is Route.LOCAL
    assert Route.REMOTE not in result.selection.permitted
    assert result.route is Route.DETERMINISTIC_HANDOFF
    assert result.outcome is RequestOutcome.REFUSED
    fallback = next(e for e in recorded if e['event_type'] == 'mio.route.fallback')
    assert 'Core reserve is unmeasured' in fallback['reason']


@pytest.mark.parametrize(('readiness', 'reason'), [
    ('not_assessed', 'local_not_assessed_no_answer'),
    ('unknown', 'local_unknown_readiness_no_answer'),
])
def test_local_without_a_failure_does_not_fall_back(setup_router, monkeypatch, readiness, reason):
    router, calls = setup_router()
    monkeypatch.setattr(router._local, 'handle', lambda request: {
        'readiness': readiness, 'reason': 'fixture assessment absent',
    })
    result = invoke(router, local=True)
    recorded = events(router)
    assert result.outcome is RequestOutcome.REFUSED
    local = local_terminal(recorded)
    assert local['terminal_event'] == TerminalEvent.NO_ANSWER.value
    assert local['reason'] == reason
    assert local['fallback_available'] is False
    assert not any(e['event_type'] == 'mio.route.fallback' for e in recorded)
    assert result.route is Route.DETERMINISTIC_HANDOFF


def test_no_answer_terminal_audit_failure_propagates(setup_router, monkeypatch):
    router, calls = setup_router()
    monkeypatch.setattr(router._local, 'handle', lambda request: {
        'readiness': 'not_assessed', 'reason': 'fixture assessment absent',
    })
    append = router.ledger.append

    def record(event):
        if event['event_type'] == 'mio.route.terminal':
            raise AuditUnavailable('fixture terminal append failure')
        return append(event)

    monkeypatch.setattr(router.ledger, 'append', record)
    with pytest.raises(AuditUnavailable):
        invoke(router, local=True)
    assert not any(e['event_type'] == 'mio.route.fallback' for e in events(router))
