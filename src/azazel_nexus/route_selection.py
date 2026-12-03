"""How a request's route is recorded, and the words for how it ended (#81).

`docs/mio-route-policy.md` §3–§8. A **pure decision layer**: it takes readings
and returns a decision. There is no client here, no socket, no HTTP, no TLS
and no provider execution -- `tests/unit/test_route_selection.py` scans for
them.

## One candidate

There is one route, the deterministic handoff. The remote candidate left
with the remote inference transport (ADR-0014, PR3b) and the local model
with local inference (ADR-0016, PR4). The fallback rule went with them: there
is nothing to fall back to, and the handoff is the floor anyway. An older
build's selection, fallback and terminal rows that name `local` or `remote`
are verified with their chain and never read here.

## What the record carries, and what it must never

The decision names the candidate, its disposition and reason. It carries
**no request**: no prompt, no body, no evidence, no identifier and no
endpoint.

## Never say a failed route completed

The terminal vocabulary is kept: `RequestOutcome` has no `COMPLETED`, and
only `TerminalEvent.ANSWERED` maps to `RequestOutcome.ANSWERED`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from .mio_profile import MioProfile
from .routing import Route
from .sanitizer import PrivacyClass

__all__ = [
    "CandidateReading",
    "Disposition",
    "NEVER_ANSWERED",
    "RequestOutcome",
    "Selection",
    "SelectionRefused",
    "TerminalEvent",
    "outcome_for",
    "select",
]

class SelectionRefused(Exception):
    """A decision that cannot be made from what was supplied."""


class Disposition(str, Enum):
    """What became of one candidate. Five outcomes, none of them a flag.

    `EXCLUDED` and `UNPREDICTABLE` are **different words**: the first is a
    permission an operator can grant, the second is evidence nobody has
    gathered. Telling an operator to change a policy when what is missing is
    a measurement sends them to the wrong place.
    """

    SELECTED = "selected"
    #: Not permitted. Speed was never consulted.
    EXCLUDED = "excluded"
    #: Permitted, but there is not enough fresh evidence to predict it.
    UNPREDICTABLE = "unpredictable"
    #: Permitted and predictable, and predicted to miss the deadline.
    MISSES_DEADLINE = "misses deadline"
    #: Permitted, predictable, inside the deadline, and not the soonest.
    NOT_SOONEST = "not soonest"


@dataclass(frozen=True)
class CandidateReading:
    """One candidate's fate in one decision, with the reason for it."""

    candidate: Route
    disposition: Disposition
    reason: str
    predicted_ms: Optional[int] = None
    sample_count: int = 0

    def __post_init__(self) -> None:
        if not str(self.reason).strip():
            raise SelectionRefused(
                f"{self.candidate.value} has no reason; a candidate an operator "
                "cannot account for is one they will route around"
            )

    def as_event(self) -> dict:
        return {
            "candidate": self.candidate.value,
            "disposition": self.disposition.value,
            "reason": self.reason,
            "predicted_ms": self.predicted_ms,
            "sample_count": self.sample_count,
        }


@dataclass(frozen=True)
class Selection:
    """The route, every candidate's fate, and the basis for the comparison."""

    route: Route
    reason: str
    candidates: tuple[CandidateReading, ...]
    profile: MioProfile
    privacy_class: PrivacyClass
    #: The permitted set at the moment of the decision. A fallback may not
    #: leave it, so it is recorded rather than recomputed later.
    permitted: tuple[Route, ...]

    def __post_init__(self) -> None:
        seen = [reading.candidate for reading in self.candidates]
        if len(seen) != len(set(seen)):
            raise SelectionRefused("a candidate appears twice in one decision")
        if self.route not in seen:
            raise SelectionRefused(
                f"the chosen route {self.route.value!r} is not among the "
                "candidates considered"
            )

    def reading_for(self, candidate: Route) -> Optional[CandidateReading]:
        for reading in self.candidates:
            if reading.candidate is candidate:
                return reading
        return None

    def as_event(self) -> dict:
        """Bounded by construction: at most one entry per route, and no request."""

        return {
            "event_type": "mio.route.selected",
            "route": self.route.value,
            "reason": self.reason,
            "profile": self.profile.value,
            "privacy_class": self.privacy_class.value,
            "permitted": [route.value for route in self.permitted],
            "candidates": [reading.as_event() for reading in self.candidates],
        }


def select(
    *,
    profile: MioProfile,
    privacy_class: PrivacyClass,
    deadline_ms: int,
) -> Selection:
    """The deterministic handoff, with its reading.

    There is one candidate, so there is nothing to permit, predict or rank.
    The decision is still recorded with the same shape it always had, so an
    operator reading the ledger sees why the request was answered the way it
    was.
    """

    if deadline_ms < 1:
        raise SelectionRefused("a deadline is a positive number of milliseconds")
    reading = CandidateReading(
        candidate=Route.DETERMINISTIC_HANDOFF,
        disposition=Disposition.SELECTED,
        reason=(
            "the deterministic handoff is the only route this build has; it "
            "calls no model and is never removed"
        ),
    )
    return Selection(
        route=Route.DETERMINISTIC_HANDOFF,
        reason="the deterministic handoff answers: no AI route exists in this build",
        candidates=(reading,),
        profile=profile,
        privacy_class=privacy_class,
        permitted=(Route.DETERMINISTIC_HANDOFF,),
    )


class TerminalEvent(str, Enum):
    """What ended a request's use of a route."""

    ANSWERED = "answered"
    #: No advisory was produced, without a route failure or a fallback.
    NO_ANSWER = "no answer"
    FAILED = "failed"
    TIMED_OUT = "timed out"
    CANCELLED = "cancelled"
    POLICY_CHANGED = "policy changed"
    #: The response came back and was not advice (#98).
    #:
    #: The remote-only words (`remote opt-in withdrawn`, `mutual TLS did not
    #: hold`, `sanitisation did not hold`) left with the remote route (PR3b).
    #: An older build's terminal rows that carry them are verified with their
    #: chain and never read here.
    #:
    #: A provider that answers with a command has answered. It has not
    #: advised, and `ANSWERED` is the word for having advised.
    NOT_ADVICE = "the response was not advice"


class RequestOutcome(str, Enum):
    """How a request ended on a route.

    There is deliberately **no `COMPLETED`**. "Completed" is the word that
    would let a cancelled, failed, timed-out or re-policied request be
    reported as though the route had done its job. Success has its own word,
    `ANSWERED`, and the others have theirs — so the ambiguous one
    is absent from the vocabulary rather than forbidden by a check that could
    be edited.
    """

    ANSWERED = "answered"
    FELL_BACK = "fell back"
    REFUSED = "refused"
    ABANDONED = "abandoned"


#: Which terminal events may never be reported as the route having answered.
NEVER_ANSWERED = (
    TerminalEvent.NO_ANSWER,
    TerminalEvent.FAILED,
    TerminalEvent.TIMED_OUT,
    TerminalEvent.CANCELLED,
    TerminalEvent.POLICY_CHANGED,
    TerminalEvent.NOT_ADVICE,
)


def outcome_for(
    event: TerminalEvent, *, fallback_available: bool
) -> RequestOutcome:
    """Map what happened to how the request ended. Never to `ANSWERED` but for one.

    Only `TerminalEvent.ANSWERED` produces `RequestOutcome.ANSWERED`.
    No advisory without a failure ends the attempt as `REFUSED`, even when
    a fallback is available. Other endings follow their refusal, cancellation
    or fallback rules — they never report the route as having delivered.
    """

    if event is TerminalEvent.ANSWERED:
        return RequestOutcome.ANSWERED
    if event is TerminalEvent.NO_ANSWER:
        return RequestOutcome.REFUSED
    if event is TerminalEvent.POLICY_CHANGED:
        # A permit change, not a failure. The route is removed rather than
        # retried, and the request is answered elsewhere or not at all.
        return RequestOutcome.FELL_BACK if fallback_available else RequestOutcome.REFUSED
    if event is TerminalEvent.CANCELLED:
        return RequestOutcome.ABANDONED
    return RequestOutcome.FELL_BACK if fallback_available else RequestOutcome.REFUSED
