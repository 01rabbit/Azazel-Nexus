"""What the operator sees after installation, and what they may do next (#99).

This is the one screen for M.I.O. commissioning. It used to carry the model
catalog, the offline import stages and five confirmations; the local model
path left with ADR-0016 (fetch, import, admission and inference), and with
it the catalog and import sections, the licence, import, acquisition and
provider-admission confirmations, and the admission-gate reasons. What
remains is what still holds on a node that has no AI provider.

## Answers that are mechanical are not questions

RAM, disk and the selected profile are read and **shown**, not asked. A
question whose answer is already determined is a question that teaches an
operator their answers do not matter.

## An option that cannot be chosen is shown with its reason

Never removed. Every operation here carries `available` and a `reason`, and
the reason is present whether it is available or not.

## Every confirmation is its own operation and its own audit transition

One remains: the profile. A new thing to consent to is added as a new
member of `Confirmation`, with its own row and its own transition, rather
than folded into an existing one's wording.

## Reading this screen does nothing

The view is a **pure function of facts it is handed**. It opens no file,
hashes nothing, fetches nothing, admits nothing and starts nothing, and it
writes no audit event -- not by a guard that could be edited, but because
this module performs no I/O at all.

## A fact this account could not read is said so

The status read model builds this screen as whichever account runs
`status`. A fact the caller could not read is passed as `None`, and the row
says *not read* with a code: never absent or zero, which would each be an
answer to a question nobody could ask.

## The provider row says there is none

`ProviderState.UNAVAILABLE`, with the one code `no_provider_in_build`. No
gate is consulted, because there is nothing for a gate to admit. The
on-premises advice that comes after first light is designed anew
(ADR-0015).

## The sentence does not move

`STATUS_SENTENCE` is what this build says about M.I.O., on every path
through this module.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from .mio_profile import MioProfile, profile_rows
from .resource_profile import (
    PROFILE_ORDER,
    ResourceProfile,
    select_profile,
)
# The floors are the selector's, deliberately imported rather than restated:
# `support-matrix.md` forbids these numbers appearing with different values
# anywhere, and a screen that carried its own copy would be the place they
# first diverged.
from .resource_profile import _FLOORS as _SELECTOR_FLOORS

__all__ = [
    "Confirmation",
    "NodeResources",
    "Operation",
    "OperatorView",
    "Possibility",
    "PROVIDER_REASON_CODES",
    "ProviderState",
    "STATUS_SENTENCE",
    "Section",
    "ViewFacts",
    "build_view",
    "possibilities",
]

#: What this build says about M.I.O., unchanged by anything on this screen.
STATUS_SENTENCE = (
    "M.I.O. answers with the deterministic handoff; this build has no AI "
    "provider (ADR-0016)"
)

#: The nominal memory classes an operator sees as possibilities. These are
#: the Core reserve's classes -- the selector's three floors -- and not the
#: four that performance and retention targets are recorded against, which
#: include 64 GB. `docs/hardware-gates.md` HG-05 holds why those two counts
#: differ without contradicting.
NOMINAL_CLASS_GIB = (8, 16, 32)


class ProviderState(str, Enum):
    """Whether anything may run. One word in this build."""

    #: No provider integration is installed on this node -- or in this build.
    UNAVAILABLE = "unavailable"


class Confirmation(str, Enum):
    """The things an operator may be asked to stand behind: the profile.

    The licence acknowledgement, model import, model acquisition and
    provider admission left with the local model path (ADR-0016). A new thing
    to consent to is added **here**, where it gets its own row, its own
    reason and its own audit transition.
    """

    PROFILE = "profile"


#: The audit transition each confirmation would write **if it were performed**.
TRANSITION_FOR = {
    Confirmation.PROFILE: "mio.profile.commissioned",
}


@dataclass(frozen=True)
class NodeResources:
    """What was read from the host, for display only.

    Not an admission input. `capability-model.md` §2 is explicit that a
    hardware class is never evidence that a capability fits, and this screen
    is the most likely place for that to be forgotten.
    """

    usable_mib: Optional[int]
    disk_total_mib: Optional[int]
    disk_free_mib: Optional[int]

    @property
    def profile(self) -> Optional[ResourceProfile]:
        if self.usable_mib is None:
            return None
        return select_profile(self.usable_mib)


@dataclass(frozen=True)
class Possibility:
    """What a host of some class would select. A statement about hardware.

    It is not an offer, not a recommendation and not a thing to act on: no
    model is chosen or started because a class appears here.
    """

    nominal_gib: int
    profile: ResourceProfile
    is_this_node: bool

    def as_row(self) -> dict:
        return {
            "nominal_gib": self.nominal_gib,
            "profile": self.profile.value,
            "is_this_node": self.is_this_node,
            "note": (
                "what a host of this class selects. A class is not evidence "
                "that any capability fits, and nothing is chosen or started "
                "because it appears here"
            ),
        }


@dataclass(frozen=True)
class Operation:
    """One thing an operator may do next, available or not, always with why."""

    confirmation: Confirmation
    available: bool
    reason: str

    def __post_init__(self) -> None:
        if not str(self.reason).strip():
            raise ValueError(
                "an operation carries a reason whether or not it is available. "
                "An option that is merely absent is one somebody goes looking for"
            )

    @property
    def transition(self) -> str:
        """The audit event performing it would write. Reading writes none."""

        return TRANSITION_FOR[self.confirmation]

    def as_row(self) -> dict:
        return {
            "confirmation": self.confirmation.value,
            "available": self.available,
            "reason": self.reason,
            "transition": self.transition,
        }


@dataclass(frozen=True)
class Section:
    """One block of the screen. Rows are already display-ready."""

    key: str
    title: str
    rows: tuple

    def as_document(self) -> dict:
        return {"key": self.key, "title": self.title, "rows": [dict(r) for r in self.rows]}


#: Why there is no provider: there is none in this build (ADR-0016).
PROVIDER_REASON_CODES = frozenset({"no_provider_in_build"})


@dataclass(frozen=True)
class ViewFacts:
    """Everything the screen is built from, read by the caller.

    Gathered once and passed in, so that building the view cannot read
    anything -- see the module docstring.
    """

    #: `None`: the commissioned ceiling could not be read by this account.
    profile: Optional[MioProfile]
    #: `None`: the Core reserve record could not be read by this account.
    reserve_measured: Optional[bool]
    resources: NodeResources


@dataclass(frozen=True)
class OperatorView:
    """The screen. A value, produced by a pure function, that writes nothing."""

    sections: tuple
    operations: tuple
    status_sentence: str = STATUS_SENTENCE

    def operation(self, confirmation: Confirmation) -> Operation:
        for operation in self.operations:
            if operation.confirmation is confirmation:
                return operation
        raise KeyError(confirmation)

    def section(self, key: str) -> Section:
        for section in self.sections:
            if section.key == key:
                return section
        raise KeyError(key)

    def as_document(self) -> dict:
        return {
            "status_sentence": self.status_sentence,
            "sections": [section.as_document() for section in self.sections],
            "operations": [operation.as_row() for operation in self.operations],
        }


def build_view(facts: ViewFacts) -> OperatorView:
    """The screen, from facts. Reads nothing, writes nothing, decides nothing."""

    return OperatorView(
        sections=(
            _cognition_section(facts),
            _resources_section(facts),
        ),
        operations=_operations(facts),
    )


# -- sections --------------------------------------------------------------


def _cognition_section(facts: ViewFacts) -> Section:
    """The profile and the provider as separate facts, never one word."""

    if None in (facts.profile, facts.reserve_measured):
        rows = [
            {"axis": "mio_profile",
             "value": facts.profile.value if facts.profile is not None else None,
             "reason": ("the ceiling on what route selection may consider; it admits "
                        "nothing by itself") if facts.profile is not None
             else "the commissioned ceiling was not read by this account",
             **({} if facts.profile is not None else {"reason_code": "not_read"})},
        ]
    else:
        rows = [row for row in profile_rows(
            profile=facts.profile,
            reserve_measured=facts.reserve_measured,
        ) if row["axis"] != "mio_provider_admission"]
    rows.append(
        {
            "axis": "provider_state",
            "value": ProviderState.UNAVAILABLE.value,
            "reason": PROVIDER_REASON,
            "reason_codes": ["no_provider_in_build"],
        }
    )
    rows.append({"axis": "mio_summary", "value": STATUS_SENTENCE, "reason": ""})
    return Section("cognition", "M.I.O.", tuple(rows))


def _resources_section(facts: ViewFacts) -> Section:
    """Read and shown, never asked -- and never an admission input."""

    resources = facts.resources
    profile = resources.profile
    rows = [
        {
            "axis": "usable_memory_mib",
            "value": resources.usable_mib,
            "reason": "what the OS reports, read once and displayed",
        },
        {
            "axis": "resource_profile",
            "value": profile.value if profile else None,
            "reason": (
                "the hardware class this node selects. A class is never "
                "evidence that a capability fits (capability model §2)"
            ),
        },
        {
            "axis": "disk_total_mib",
            "value": resources.disk_total_mib,
            "reason": "displayed",
        },
        {
            "axis": "disk_free_mib",
            "value": resources.disk_free_mib,
            "reason": "displayed",
        },
    ]
    rows.extend(p.as_row() for p in possibilities(resources))
    return Section("resources", "Resources", tuple(rows))


# -- operations ------------------------------------------------------------


def _operations(facts: ViewFacts) -> tuple:
    return (
        Operation(
            confirmation=Confirmation.PROFILE,
            available=True,
            reason=(
                "an operator may set the ceiling at any time. It admits "
                "nothing by itself"
            ),
        ),
    )


#: The provider row's reason, the same on every path.
PROVIDER_REASON = (
    "this build has no AI provider: local model inference, with its fetch, "
    "import and admission, was removed (ADR-0016). The deterministic handoff "
    "answers, and the profile does not change that"
)


def possibilities(resources: NodeResources) -> tuple:
    """What each memory class selects, with this node's class marked.

    Derived from the selector's own floors, so a floor that moves moves this
    display with it rather than leaving a second set of numbers behind.
    """

    selected = resources.profile
    rows = []
    for nominal in NOMINAL_CLASS_GIB:
        floor = _floor_for(nominal)
        profile = select_profile(floor) if floor is not None else PROFILE_ORDER[0]
        rows.append(
            Possibility(
                nominal_gib=nominal,
                profile=profile,
                is_this_node=selected is not None and profile is selected,
            )
        )
    return tuple(rows)


def _floor_for(nominal_gib: int):
    """The selector floor a host of this nominal class clears, if any."""

    target = nominal_gib * 1024
    for floor, _profile in _SELECTOR_FLOORS:
        if floor <= target:
            return floor
    return None
