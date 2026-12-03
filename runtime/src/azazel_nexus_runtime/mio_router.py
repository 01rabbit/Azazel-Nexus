"""In-process M.I.O. route owner; composed by the entry, never a daemon.

Each decision is durable before the reply. Audit failures propagate.

There is no AI route. The remote route left with ADR-0014 (PR3b) and the
local model's route with ADR-0016 (PR4), so every request is answered by the
deterministic handoff, which calls no model and records why it was reached.
The reply keeps the shape it always had -- `ai_attempts` is zero and
`failures` is empty -- so a reader of the explanation records needs no new
version for it.

An older build's ledger rows that name the local or remote route (their
selections, fallbacks, readiness, late replies and terminals) are verified
with the chain and never read here.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from azazel_nexus.mio_profile import MioProfile
from azazel_nexus.route_audit import (
    outcome_and_record,
    select_and_record,
)
from azazel_nexus.route_selection import (
    RequestOutcome,
    Selection,
    TerminalEvent,
)
from azazel_nexus.routing import Route
from azazel_nexus.sanitizer import PrivacyClass

from .mio_route_ledger import RouteLedger
from .runtime_paths import mio_state_dir


#: Kept back from every request for the deterministic terminal step: its
#: ledger records, the entry's bounded playbook-reference fetch, and the
#: validation and delivery of the reply before the deadline. A software
#: budget, not measured hardware latency.
HANDOFF_RESERVE_MS = 200


@dataclass(frozen=True)
class RouterReply:
    selection: Selection
    route: Route
    outcome: RequestOutcome
    reply: dict
    #: Always 0: there is no AI route. Kept so the reply keeps its shape.
    ai_attempts: int = 0
    #: Always empty, for the same reason.
    failures: tuple[dict, ...] = field(default_factory=tuple)


def terminal_for(reply: Mapping[str, Any]) -> TerminalEvent:
    """Readiness is not an advisory, and received bytes are not an answer."""
    outcome = reply.get("outcome")
    return {
        "advisory": TerminalEvent.ANSWERED,
        "timed_out": TerminalEvent.TIMED_OUT,
        "not_advice": TerminalEvent.NOT_ADVICE,
    }.get(outcome, TerminalEvent.FAILED)


class MioRouter:
    """Serialize calls through one owner with its own segmented route chain.

    The request is not copied to an audit record. This owner adds no socket,
    provider, admission override or process launcher.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], str] = lambda: datetime.now(UTC).isoformat(),
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ledger = RouteLedger(mio_state_dir())
        self._clock = clock
        #: The one clock every deadline of a request is measured on.
        self._monotonic = monotonic

    def _record(self, event: dict, *, reserved: bool = False,
                occurred_at: str | None = None, performed: bool = False) -> None:
        dated = {**event, "occurred_at": occurred_at if occurred_at is not None else self._clock()}
        # `performed`: the operation this record belongs to was already done,
        # so a record that cannot be written is a debt (#467).
        extra = {"performed": True} if performed else {}
        if reserved:
            # Start, capability and refusal records may use the segment's
            # control reserve; request records may not.
            self.ledger.append(dated, reserved=True, **extra)
        else:
            self.ledger.append(dated, **extra)

    def monotonic(self) -> float:
        """The clock every deadline of a request is measured on."""
        return self._monotonic()

    def remaining_ms(self, deadline_at: float) -> int:
        """Whole milliseconds left before `deadline_at`; never negative."""
        # Floored, with a nanosecond allowance so float noise in a difference
        # of two clock readings never costs a whole millisecond.
        return max(0, math.floor((deadline_at - self._monotonic()) * 1000 + 1e-6))

    def handle(
        self,
        *,
        profile: MioProfile,
        privacy_class: PrivacyClass,
        deadline_ms: int,
        deadline_at: float | None = None,
    ) -> RouterReply:
        # The request's one deadline. An entry that started measuring earlier
        # passes its own; otherwise it begins here. Nothing below adds to it.
        if deadline_at is None:
            deadline_at = self._monotonic() + deadline_ms / 1000
        selection = select_and_record(
            ledger=self.ledger,
            occurred_at=self._clock(),
            profile=profile,
            privacy_class=privacy_class,
            deadline_ms=max(1, min(deadline_ms, self.remaining_ms(deadline_at))),
        )
        return self._handoff(selection, 0, [], "selected")

    def _handoff(self, selection: Selection, attempts: int, failures: list[dict],
                 cause: str) -> RouterReply:
        """The terminal step every unanswered request reaches. It calls no AI.

        It needs nothing from Edge -- no detection, decision or evidence --
        and nothing from a provider: it records why it was reached and hands
        the request to the deterministic path, whose authority stays Edge's.
        """
        self._record({
            "event_type": "mio.route.handoff",
            "cause": cause,
            "ai_attempts": attempts,
            "failures": list(failures),
        })
        reply = {"outcome": "handoff"}
        outcome = outcome_and_record(
            ledger=self.ledger,
            occurred_at=self._clock(),
            route=Route.DETERMINISTIC_HANDOFF,
            terminal_event=terminal_for(reply),
            fallback_available=False,
        )
        return RouterReply(selection, Route.DETERMINISTIC_HANDOFF, outcome, reply,
                           ai_attempts=attempts, failures=tuple(failures))
