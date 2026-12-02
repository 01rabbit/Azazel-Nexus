"""Which permitted candidate answers, and what happens when it does not (#81).

The acceptance cases that remain with one AI candidate, each its own test:
`HG-05` unmet, too few samples, expired observations, a prediction that
misses the deadline, local chosen inside the deadline, and exactly one
fallback after a timeout. The remote cases (privacy-class refusal, the
sanitizer, the opt-in and its withdrawal, trust signals, the allowlist, and
the comparisons between local and remote) left with the remote route
(ADR-0014, PR3b).

Over all of them, the Edge answer does not move. M.I.O. is an advisory plane.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from azazel_nexus import route_selection
from azazel_nexus.mio_profile import MioProfile
from azazel_nexus.route_evidence import MIN_SAMPLES, Observation, Outcome, SizeClass, predict
from azazel_nexus.route_selection import (
    MAX_FALLBACKS,
    NEVER_ANSWERED,
    Disposition,
    RequestOutcome,
    Selection,
    SelectionRefused,
    TerminalEvent,
    fallback_once,
    outcome_for,
    select,
)
from azazel_nexus.routing import ROUTE_ORDER, Route
from azazel_nexus.sanitizer import PrivacyClass

NOW = "2026-09-21T12:00:00Z"
HG05 = "the Core reserve is unmeasured (HG-05), so no local provider is admitted"


def samples(*, candidate: str, elapsed: int, count: int = MIN_SAMPLES, at: str = "2026-09-21T11:59:00Z"):
    return [
        Observation(
            candidate=candidate,
            at=at,
            elapsed_ms=elapsed,
            outcome=Outcome.ANSWERED,
            request_size=SizeClass.SMALL,
            response_size=SizeClass.SMALL,
            queue_depth=0,
            cold_start=False,
        )
        for _ in range(count)
    ]


def predictions_for(*, local=None):
    """`local=(elapsed, count, at)` -> the prediction map `select` takes."""

    if local is None:
        return {}
    elapsed, count, at = local
    return {Route.LOCAL: predict(samples(candidate="local", elapsed=elapsed, count=count, at=at),
                                 candidate="local", as_of=NOW)}


def a_selection(
    *,
    local_admitted=True,
    privacy_class=PrivacyClass.P0_PUBLIC,
    predictions=None,
    deadline_ms=1000,
    profile=MioProfile.FASTEST_PERMITTED,
):
    return select(
        profile=profile,
        privacy_class=privacy_class,
        local_admitted=local_admitted,
        local_refusal=HG05,
        predictions=predictions or {},
        deadline_ms=deadline_ms,
    )


# -- the candidates ---------------------------------------------------------


def test_there_are_two_candidates_and_no_remote() -> None:
    """The remote route was removed (ADR-0014, PR3b)."""

    assert [route.value for route in Route] == ["deterministic handoff", "local"]
    assert ROUTE_ORDER == (Route.DETERMINISTIC_HANDOFF, Route.LOCAL)
    with pytest.raises(ValueError):
        Route("remote")
    with pytest.raises(TypeError):
        select(profile=MioProfile.FASTEST_PERMITTED, privacy_class=PrivacyClass.P0_PUBLIC,
               remote=object(), local_admitted=True, local_refusal=HG05,
               predictions={}, deadline_ms=1000)


def test_the_remote_only_endings_are_gone() -> None:
    values = {event.value for event in TerminalEvent}
    for retired in ("remote opt-in withdrawn", "mutual TLS did not hold",
                    "sanitisation did not hold"):
        assert retired not in values


# -- permission, checked before speed --------------------------------------


def test_hg05_unmet_excludes_local() -> None:
    """The state of every node in this build."""

    selection = a_selection(local_admitted=False)
    assert selection.route is Route.DETERMINISTIC_HANDOFF
    local = selection.reading_for(Route.LOCAL)
    assert local.disposition is Disposition.EXCLUDED
    assert "HG-05" in local.reason
    assert selection.permitted == (Route.DETERMINISTIC_HANDOFF,)


# -- evidence --------------------------------------------------------


def test_too_few_samples_is_unpredictable_not_excluded() -> None:
    """A permission an operator can grant, versus evidence nobody has."""

    selection = a_selection(
        predictions=predictions_for(local=(10, MIN_SAMPLES - 1, "2026-09-21T11:59:00Z")),
    )
    local = selection.reading_for(Route.LOCAL)
    assert local.disposition is Disposition.UNPREDICTABLE
    assert local.disposition is not Disposition.EXCLUDED
    assert selection.route is Route.DETERMINISTIC_HANDOFF


def test_expired_observations_make_a_candidate_unpredictable() -> None:
    """A stale answer is a permanent setting, so it is not kept."""

    selection = a_selection(
        predictions=predictions_for(local=(10, MIN_SAMPLES * 2, "2026-09-21T09:00:00Z")),
    )
    assert selection.reading_for(Route.LOCAL).disposition is Disposition.UNPREDICTABLE
    assert selection.route is Route.DETERMINISTIC_HANDOFF


def test_a_prediction_that_misses_the_deadline_is_not_chosen() -> None:
    """And it is a different word from unpredictable."""

    selection = a_selection(
        deadline_ms=100,
        predictions=predictions_for(local=(5000, MIN_SAMPLES, "2026-09-21T11:59:00Z")),
    )
    local = selection.reading_for(Route.LOCAL)
    assert local.disposition is Disposition.MISSES_DEADLINE
    assert local.predicted_ms == 5000
    assert selection.route is Route.DETERMINISTIC_HANDOFF


def test_nothing_predictable_claims_nothing_is_fastest() -> None:
    """The degradation reason, rather than a guess."""

    selection = a_selection(local_admitted=True)
    assert selection.route is Route.DETERMINISTIC_HANDOFF
    assert "not gathered" in selection.reading_for(Route.DETERMINISTIC_HANDOFF).reason
    assert "fastest" not in selection.reason.lower() or "Nothing" in selection.reason


# -- the choice -----------------------------------------------------------


def test_local_is_chosen_inside_the_deadline() -> None:
    selection = a_selection(
        predictions=predictions_for(local=(200, MIN_SAMPLES, "2026-09-21T11:59:00Z")),
    )
    assert selection.route is Route.LOCAL
    assert selection.reading_for(Route.LOCAL).disposition is Disposition.SELECTED
    assert selection.permitted == (Route.DETERMINISTIC_HANDOFF, Route.LOCAL)


def test_the_same_readings_give_the_same_route() -> None:
    """A decision that does not replay cannot be audited."""

    def once():
        return a_selection(
            predictions=predictions_for(local=(300, MIN_SAMPLES, "2026-09-21T11:59:00Z")),
        )

    assert once().as_event() == once().as_event()


# -- after the decision ----------------------------------------------------


def test_exactly_one_fallback_after_a_timeout() -> None:
    """The second failure is evidence, not a third chance."""

    selection = a_selection(
        predictions=predictions_for(local=(200, MIN_SAMPLES, "2026-09-21T11:59:00Z")),
    )
    first = fallback_once(selection=selection, failed=Route.LOCAL, already_spent=False)
    assert first.route is Route.DETERMINISTIC_HANDOFF and first.spent is True
    second = fallback_once(selection=selection, failed=Route.LOCAL, already_spent=True)
    assert second.route is Route.DETERMINISTIC_HANDOFF
    assert MAX_FALLBACKS == 1


def test_a_fallback_never_returns_to_the_route_that_failed() -> None:
    """A retry to the same provider is the same attempt again."""

    selection = a_selection(
        predictions=predictions_for(local=(200, MIN_SAMPLES, "2026-09-21T11:59:00Z")),
    )
    decision = fallback_once(selection=selection, failed=Route.LOCAL, already_spent=False)
    assert decision.route is not Route.LOCAL


def test_a_fallback_never_leaves_the_permitted_set() -> None:
    """Widening on failure is the direction that must be impossible."""

    selection = a_selection(
        predictions=predictions_for(local=(200, MIN_SAMPLES, "2026-09-21T11:59:00Z")),
    )
    decision = fallback_once(selection=selection, failed=Route.LOCAL, already_spent=False)
    assert decision.route is Route.DETERMINISTIC_HANDOFF
    assert decision.route in selection.permitted


def test_a_caller_cannot_widen_the_fallback_by_supplying_a_wider_set() -> None:
    """`still_permitted` may only narrow.

    The case that reaches the membership check is a caller passing a route
    the decision never permitted -- which is how a failure would become a
    reason to widen. Here local was never admitted, the handoff "failed",
    and the caller offers local anyway.
    """

    selection = a_selection(local_admitted=False)
    assert Route.LOCAL not in selection.permitted
    decision = fallback_once(
        selection=selection,
        failed=Route.DETERMINISTIC_HANDOFF,
        already_spent=False,
        still_permitted=(Route.DETERMINISTIC_HANDOFF, Route.LOCAL),
    )
    assert decision.route is Route.DETERMINISTIC_HANDOFF


# -- the word that must not exist -----------------------------------------


def test_there_is_no_completed_outcome() -> None:
    """Absent from the vocabulary, not forbidden by a check that could be edited."""

    assert "COMPLETED" not in {o.name for o in RequestOutcome}
    source = pathlib.Path(route_selection.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    enum_members = {
        node.targets[0].id
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id.isupper()
    }
    assert "COMPLETED" not in enum_members


@pytest.mark.parametrize("event", list(NEVER_ANSWERED))
def test_no_ending_but_answering_reports_the_route_as_having_answered(event) -> None:
    """Cancellation, failure, timeout, no answer and a policy change."""

    for fallback_available in (True, False):
        outcome = outcome_for(event, fallback_available=fallback_available)
        assert outcome is not RequestOutcome.ANSWERED


def test_answering_is_the_one_ending_that_answers() -> None:
    """Otherwise the test above passes by nothing ever answering."""

    assert outcome_for(TerminalEvent.ANSWERED, fallback_available=False) is (
        RequestOutcome.ANSWERED
    )


def test_every_terminal_event_is_accounted_for() -> None:
    assert set(NEVER_ANSWERED) == set(TerminalEvent) - {TerminalEvent.ANSWERED}


def test_not_advice_is_its_own_ending() -> None:
    """A provider that answers with a command has answered; it has not advised."""

    assert TerminalEvent.NOT_ADVICE is not TerminalEvent.FAILED
    values = [event.value for event in TerminalEvent]
    assert len(values) == len(set(values)), "two endings share a word"


# -- the record ------------------------------------------------------------


def test_every_candidate_appears_with_a_reason() -> None:
    """An operator who cannot see why a candidate was not used cannot act on it."""

    for local_admitted in (True, False):
        selection = a_selection(
            local_admitted=local_admitted,
            predictions=predictions_for(local=(200, MIN_SAMPLES, "2026-09-21T11:59:00Z")),
        )
        assert Route.LOCAL in {r.candidate for r in selection.candidates}
        for reading in selection.candidates:
            assert reading.reason.strip()


def test_the_record_is_bounded_and_carries_no_request() -> None:
    selection = a_selection(
        predictions=predictions_for(local=(200, MIN_SAMPLES, "2026-09-21T11:59:00Z")),
    )
    event = selection.as_event()
    assert len(event["candidates"]) <= len(Route)
    flattened = repr(event).lower()
    for forbidden in ("prompt", "body", "endpoint", "identifier", "evidence", "token", "secret",
                      "remote"):
        assert forbidden not in flattened, forbidden


def test_a_decision_naming_a_route_it_did_not_consider_is_refused() -> None:
    with pytest.raises(SelectionRefused):
        Selection(
            route=Route.LOCAL,
            reason="r",
            candidates=(),
            profile=MioProfile.CORE,
            privacy_class=PrivacyClass.P0_PUBLIC,
            permitted=(),
        )


def test_a_candidate_with_no_reason_is_refused() -> None:
    from azazel_nexus.route_selection import CandidateReading

    with pytest.raises(SelectionRefused):
        CandidateReading(
            candidate=Route.LOCAL, disposition=Disposition.EXCLUDED, reason="  "
        )


# -- pure decision layer ---------------------------------------------------


def test_this_module_executes_nothing_and_reaches_nowhere() -> None:
    """No client, no socket, no HTTP, no TLS, no provider execution."""

    tree = ast.parse(pathlib.Path(route_selection.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported & {
        "socket", "ssl", "http", "urllib", "requests", "httpx", "asyncio", "subprocess"
    } == set()
    names = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert not any(
        name.startswith(("run", "exec", "send", "launch", "start", "enforce"))
        for name in names
    ), sorted(names)


def test_no_decision_moves_the_edge_answer() -> None:
    """Over every acceptance case. M.I.O. is an advisory plane."""

    from azazel_nexus.edge_package import inspect as inspect_edge

    root = pathlib.Path("/nonexistent-edge-core-for-route-selection")

    def edge_answer():
        answer = inspect_edge(root)
        return (answer.ready, answer.presence.value, answer.state().ready)

    baseline = edge_answer()
    assert baseline == (False, "absent", False)
    for privacy_class in PrivacyClass:
        for profile in MioProfile:
            for local_admitted in (True, False):
                selection = a_selection(
                    profile=profile,
                    privacy_class=privacy_class,
                    local_admitted=local_admitted,
                    predictions=predictions_for(
                        local=(200, MIN_SAMPLES, "2026-09-21T11:59:00Z"),
                    ),
                )
                fallback_once(
                    selection=selection,
                    failed=selection.route,
                    already_spent=False,
                )
                for event in TerminalEvent:
                    outcome_for(event, fallback_available=True)
                assert edge_answer() == baseline


@pytest.mark.parametrize("fallback_available", [False, True])
def test_no_answer_is_not_a_failure_and_never_falls_back(fallback_available) -> None:
    assert TerminalEvent.NO_ANSWER is not TerminalEvent.FAILED
    assert outcome_for(
        TerminalEvent.NO_ANSWER, fallback_available=fallback_available
    ) is RequestOutcome.REFUSED
