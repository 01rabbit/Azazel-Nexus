"""The one M.I.O. route: the deterministic handoff (#5, E2).

`docs/mio-runtime.md` §5 and §7. The no-model handoff is always available and
is never removed, in any state, under any pressure. It calls no model and
needs nothing from a provider.

## What is not here

There is no AI route. The remote route left with the remote inference
transport (ADR-0014, PR3b), and the local route left with local model
inference (ADR-0016, PR4): `Route` has one member.

The provider-era machinery went with it -- `select_route`, the request
envelope, the declared budgets and the fallback table with its shedding
order. Each of them described how a request moves between AI routes, and
with no AI route there is nowhere to move to. The rules they enforced still
hold, and now hold by construction: nothing can escalate, and nothing blocks
the deterministic path, because it is the only path.

## Older records

An older build's ledger rows may name `local` or `remote` as a route. They
are verified with their chain and **never read as a route here**:
`RETIRED_ROUTE_WORDS` lets a reader recognise them as accepted history rather
than refuse them, and nothing turns them back into a `Route`.
"""

from __future__ import annotations

from enum import Enum

__all__ = ["RETIRED_ROUTE_WORDS", "ROUTE_ORDER", "Route"]


class Route(str, Enum):
    """The deterministic handoff. Never removed."""

    DETERMINISTIC_HANDOFF = "deterministic handoff"


#: Kept as a sequence so a reader can still say "narrowest first" without a
#: special case; it has one entry.
ROUTE_ORDER = (Route.DETERMINISTIC_HANDOFF,)

#: Route words an older build wrote and this build no longer has. A reader
#: accepts a row that names one of them as history and shows nothing from it.
RETIRED_ROUTE_WORDS = frozenset({"local", "remote"})
