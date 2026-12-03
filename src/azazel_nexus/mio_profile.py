"""Which cognition routes an operator has allowed this node to consider (#82).

A **profile** is the ceiling on the candidate set that route selection may
later choose from. It is not a grant: selecting the widest profile admits no
provider -- and this build has none to admit (ADR-0016). The three words
stay, so a commissioned profile keeps its meaning for the advice designed
after first light (ADR-0015).

`docs/mio-route-policy.md` §2 is the specification. This module is its
foundation: the profile, how a profile is recommended at commissioning, and
what status shows about it.

## The path an operator actually takes

1. **Immediately after install, uncommissioned: `CORE`.** No provider is
   admitted. `profile_in_force` returns `CORE` for an uncommissioned node
   whatever is written in a file -- "it is in the config" is not a grant.
2. **At commissioning, with the Core reserve measured, the recommendation is
   `FASTEST_PERMITTED`.** That is the standard path for a normal deployment,
   not an advanced option behind a flag.
3. **The Core reserve unmeasured, and the recommendation is `CORE`**, because
   no provider could be admitted at all.

## `FASTEST_PERMITTED` means the soonest permitted route

Of the candidates that are *permitted* -- the local model and the
deterministic handoff -- take the one predicted to answer soonest **within the
deadline**. There is no remote candidate: the remote inference transport was
removed (ADR-0014) and the remote route with it (PR3b), so this profile never
reaches off the node. The word is kept so that commissioning records and the
capability ceiling (`CORE`/`LITE`/`FULL`) keep their meaning.

## A retired word

`remote-disabled` was the fourth profile: the absence of a remote route. With
no remote route anywhere it says nothing the other three do not, and no path
ever produced it on a node. It is no longer a profile. An older build's route
ledger rows that carry it are verified with their chain and never read.

## Nothing here grants authority

No profile changes Edge readiness, action authority, an activation lease, or
enforcement. M.I.O. is an advisory plane and the Azazel-Edge arbiter is the
sole decider. `tests/unit/test_mio_profile.py` drives every profile and
asserts the Edge answer is identical throughout.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Optional

__all__ = [
    "MioProfile",
    "OFFERED",
    "ProfileCommissioning",
    "ProfileRefused",
    "Recommendation",
    "admits_any_provider",
    "commission_profile",
    "profile_in_force",
    "profile_rows",
    "recommend_profile",
]


class ProfileRefused(Exception):
    """A profile statement that cannot be believed. Refused, never repaired."""


class MioProfile(str, Enum):
    """The ceiling on what route selection may consider."""

    #: No M.I.O. provider is admitted. Explanation and status only.
    CORE = "core"
    #: Approved on-premises models only.
    LOCAL_ONLY = "local-only"
    #: The earliest-answering of the permitted candidates: the local model or
    #: the deterministic handoff. Never a remote route; there is none.
    FASTEST_PERMITTED = "fastest-permitted"


@dataclass(frozen=True)
class Recommendation:
    """The profile commissioning proposes, and why that one."""

    profile: MioProfile
    reason: str
    #: What would have to change for the recommendation to widen. Empty when
    #: it is already the widest. A recommendation with no path to a wider one
    #: is a dead end an operator cannot act on.
    blocked_by: tuple[str, ...] = ()

    def as_event(self) -> dict:
        return {
            "event_type": "mio.profile.recommended",
            "profile": self.profile.value,
            "reason": self.reason,
            "blocked_by": list(self.blocked_by),
        }


def recommend_profile(*, reserve_measured: bool) -> Recommendation:
    """What commissioning should propose for this node.

    `reserve_measured` is the `HG-05` fact and is supplied, never read here:
    this module owns no measurement and must not appear to.

    An unmeasured reserve means no provider can be admitted, so the honest
    proposal is `CORE` -- proposing a wider ceiling to a node that can admit
    no local model sends an operator to configure a model nothing would
    accept.
    """

    if not reserve_measured:
        return Recommendation(
            profile=MioProfile.CORE,
            reason=(
                "the Core reserve is unmeasured (docs/hardware-gates.md HG-05), "
                "so no local provider can be admitted. Deterministic "
                "explanations continue unchanged"
            ),
            blocked_by=("the Core reserve is unmeasured (HG-05)",),
        )
    return Recommendation(
        profile=MioProfile.FASTEST_PERMITTED,
        reason=(
            "the Core reserve is measured, so a local provider may be admitted. "
            "The local model and the deterministic handoff are compared on "
            "observed evidence and the one predicted to answer soonest within "
            "the deadline is chosen"
        ),
    )


def profile_in_force(
    *, commissioned: bool, selected: Optional[MioProfile]
) -> MioProfile:
    """The profile this node actually operates under.

    An uncommissioned node is `CORE` whatever is written down. A selection
    made in a file that no commissioning confirmed is a selection nobody
    approved: being written in the configuration is not a reason to start.
    """

    if not commissioned:
        return MioProfile.CORE
    if selected is None:
        return MioProfile.CORE
    if not isinstance(selected, MioProfile):  # pragma: no cover - caller error
        raise ProfileRefused(f"{selected!r} is not a profile this node knows")
    return selected


def admits_any_provider(profile: MioProfile) -> bool:
    """Whether any provider may be admitted under this profile.

    False only for `CORE`. **This is a ceiling, not a grant**: `True` here
    means route selection may consider a candidate, never that one exists.
    Every admission gate still runs, and on every node in this build the
    resource gate refuses for want of a measured Core reserve.
    """

    return profile is not MioProfile.CORE


def profile_rows(
    *, profile: MioProfile, reserve_measured: bool
) -> tuple[Mapping[str, object], ...]:
    """What status shows about the cognition ceiling.

    Two separate facts. One word cannot carry them: a node may be on
    `FASTEST_PERMITTED` and still admit nothing because the reserve is
    unmeasured -- and an operator reading a single summary word would go
    looking for the wrong thing.
    """

    return (
        {
            "axis": "mio_profile",
            "value": profile.value,
            "reason": (
                "the ceiling on what route selection may consider; it admits "
                "nothing by itself"
            ),
        },
        {
            "axis": "mio_provider_admission",
            "value": "possible" if reserve_measured else "refused",
            "reason": (
                "providers may be admitted"
                if reserve_measured
                else "the Core reserve is unmeasured (HG-05), so every provider "
                "is refused at the resource gate whatever the profile permits"
            ),
        },
    )


# -- commissioning ---------------------------------------------------------


@dataclass(frozen=True)
class ProfileCommissioning:
    """The profile an operator settled on, and what they were told.

    The **recommendation** is recorded alongside the **choice**. An operator
    who took the recommendation and one who overrode it have done different
    things, and a record that kept only the outcome could not tell them
    apart -- which is exactly what an audit of a widened route needs.
    """

    chosen: MioProfile
    recommended: MioProfile
    operator: str
    at: str
    #: Why the recommendation was what it was, carried so the record explains
    #: itself without the reader re-deriving it from state that has moved on.
    recommendation_reason: str

    def __post_init__(self) -> None:
        for field_name in ("operator", "at"):
            if not str(getattr(self, field_name)).strip():
                raise ProfileRefused(f"a profile commissioning records {field_name}")

    @property
    def overrode_recommendation(self) -> bool:
        return self.chosen is not self.recommended

    @property
    def widened(self) -> bool:
        """Whether the operator chose something wider than was recommended.

        Narrowing is unremarkable; widening is the direction an audit reader
        is looking for.
        """

        return _WIDTH[self.chosen] > _WIDTH[self.recommended]

    def as_event(self) -> dict:
        return {
            "event_type": "mio.profile.commissioned",
            "chosen": self.chosen.value,
            "recommended": self.recommended.value,
            "overrode_recommendation": self.overrode_recommendation,
            "widened": self.widened,
            "operator": self.operator,
            "at": self.at,
            "recommendation_reason": self.recommendation_reason,
        }


#: How much each profile lets route selection consider. Narrowest first, so
#: "wider than recommended" is a comparison rather than a set of cases.
_WIDTH = {
    MioProfile.CORE: 0,
    MioProfile.LOCAL_ONLY: 1,
    MioProfile.FASTEST_PERMITTED: 2,
}

#: The order the three are offered in. Narrowest first: a list that opens with
#: the widest option is a list that recommends it by placement.
OFFERED = (
    MioProfile.CORE,
    MioProfile.LOCAL_ONLY,
    MioProfile.FASTEST_PERMITTED,
)

#: How many times an unparsed answer is re-asked before the step refuses.
#: Matching `wizard._MAX_REASKS`: an answer nobody understood is not a
#: choice, and treating it as one commissions a profile by typo.
MAX_REASKS = 3


def commission_profile(
    *,
    ask,
    confirm,
    reserve_measured: bool,
    operator: str,
    at: str,
) -> ProfileCommissioning:
    """Offer the three profiles, record which one an operator settled on.

    **This is the first time a profile is presented.** Installation leaves
    `CORE` in force and asks nothing; a node that has not been commissioned
    is `CORE` whatever a file says (`profile_in_force`).

    All three are always offered. Offering only the recommended one would make
    the recommendation a decision, and the operator is the one deciding --
    but the recommendation, and the reason for it, travel with the question
    and into the record.
    """

    recommendation = recommend_profile(reserve_measured=reserve_measured)
    choices = tuple(profile.value for profile in OFFERED)
    prompt = (
        "Which cognition profile should this node operate under? "
        f"Recommended: {recommendation.profile.value} "
        f"({recommendation.reason})"
    )
    if recommendation.blocked_by:
        prompt += (
            " -- a wider profile would need: "
            + "; ".join(recommendation.blocked_by)
        )
    for _ in range(MAX_REASKS):
        answer = str(ask(prompt, choices)).strip()
        if answer in choices:
            chosen = MioProfile(answer)
            break
    else:
        raise ProfileRefused(
            f"no answer from {choices} after {MAX_REASKS} attempts. An "
            "unparsed answer is not a choice, and a profile commissioned by "
            "a typo is a ceiling nobody decided on"
        )

    summary = (
        f"Commission this node as {chosen.value}"
        + (
            f" (wider than the recommended {recommendation.profile.value})"
            if _WIDTH[chosen] > _WIDTH[recommendation.profile]
            else ""
        )
        + ". This sets what route selection may consider; it admits no "
        "provider by itself."
    )
    if not confirm(summary):
        raise ProfileRefused(
            "the operator did not confirm the profile; nothing was recorded, "
            "so this node remains CORE"
        )
    return ProfileCommissioning(
        chosen=chosen,
        recommended=recommendation.profile,
        operator=operator,
        at=at,
        recommendation_reason=recommendation.reason,
    )
