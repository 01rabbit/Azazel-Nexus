"""The route decision record and the words for how a request ended (#81).

There is one candidate, the deterministic handoff: the remote route left with
ADR-0014 (PR3b) and the local model with ADR-0016 (PR4), and the fallback rule
with them. What stays checked is that the decision is still recorded with a
reason and no request, that no ending but answering reports a route as having
answered, and that the module reaches nowhere.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from azazel_nexus import route_selection
from azazel_nexus.mio_profile import MioProfile
from azazel_nexus.route_selection import (
    NEVER_ANSWERED,
    Disposition,
    RequestOutcome,
    Selection,
    SelectionRefused,
    TerminalEvent,
    outcome_for,
    select,
)
from azazel_nexus.routing import Route
from azazel_nexus.sanitizer import PrivacyClass


def a_selection(*, profile=MioProfile.FASTEST_PERMITTED,
                privacy_class=PrivacyClass.P0_PUBLIC, deadline_ms=1000):
    return select(profile=profile, privacy_class=privacy_class, deadline_ms=deadline_ms)


# -- the one candidate ------------------------------------------------------


@pytest.mark.parametrize("profile", list(MioProfile))
@pytest.mark.parametrize("privacy_class", list(PrivacyClass))
def test_every_request_is_answered_by_the_deterministic_handoff(profile, privacy_class) -> None:
    selection = a_selection(profile=profile, privacy_class=privacy_class)
    assert selection.route is Route.DETERMINISTIC_HANDOFF
    assert selection.permitted == (Route.DETERMINISTIC_HANDOFF,)
    [reading] = selection.candidates
    assert reading.candidate is Route.DETERMINISTIC_HANDOFF
    assert reading.disposition is Disposition.SELECTED
    assert reading.reason.strip()


def test_the_fallback_rule_is_gone() -> None:
    for name in ("fallback_once", "FallbackDecision", "MAX_FALLBACKS"):
        assert not hasattr(route_selection, name), name


def test_a_deadline_is_a_positive_number_of_milliseconds() -> None:
    with pytest.raises(SelectionRefused):
        a_selection(deadline_ms=0)


def test_the_same_inputs_give_the_same_record() -> None:
    assert a_selection().as_event() == a_selection().as_event()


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


def test_the_record_is_bounded_and_carries_no_request() -> None:
    event = a_selection().as_event()
    assert len(event["candidates"]) <= len(Route)
    flattened = repr(event).lower()
    for forbidden in ("prompt", "body", "endpoint", "identifier", "evidence", "token", "secret",
                      "remote", "local"):
        assert forbidden not in flattened, forbidden


def test_a_decision_naming_a_route_it_did_not_consider_is_refused() -> None:
    with pytest.raises(SelectionRefused):
        Selection(
            route=Route.DETERMINISTIC_HANDOFF,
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
            candidate=Route.DETERMINISTIC_HANDOFF, disposition=Disposition.SELECTED, reason="  "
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
            a_selection(profile=profile, privacy_class=privacy_class)
            for event in TerminalEvent:
                outcome_for(event, fallback_available=True)
            assert edge_answer() == baseline


@pytest.mark.parametrize("fallback_available", [False, True])
def test_no_answer_is_not_a_failure_and_never_falls_back(fallback_available) -> None:
    assert TerminalEvent.NO_ANSWER is not TerminalEvent.FAILED
    assert outcome_for(
        TerminalEvent.NO_ANSWER, fallback_available=fallback_available
    ) is RequestOutcome.REFUSED
