"""What the M.I.O. cognition plane can say, with a reason per dimension (#5, E2).

`docs/mio-runtime.md` is the contract.

## The one sentence that does not move

M.I.O. is advisory. Nothing here authorizes or executes an Edge action, in any
state, under any resource profile. `CognitionState` names what the node can
currently *say*, never what it may decide.

## Core only

There is no AI provider in this build. The remote route left with ADR-0014
(PR3b), and local model inference with its admission gates -- the provider
declaration, `admit_local_model`, the gate order and the `LOCAL` state --
left with ADR-0016 (PR4). The node is `CORE ONLY`, deterministic
explanations continue unchanged, and nothing here sends, loads or runs a
model. `tests/unit/test_cognition.py` scans for a client, a socket, a URL
and an egress function and finds none.

The on-premises advice that comes after first light is designed anew
(ADR-0015); it is not this module's old gate chain restored.

## The Core reserve is still reported

`docs/capability-model.md` §2: whether a hardware class can carry a workload
is subject to the measured Core reserve, which for Nexus is still
**unmeasured** (`docs/hardware-gates.md` HG-05). The resource reason keeps
saying so, because it is true of the node whatever runs on it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from .core_reserve import CoreReserve
from .resource_profile import ResourceProfile

__all__ = [
    "CognitionReading",
    "CognitionState",
    "ResourceEvidence",
    "read_cognition",
]


class CognitionState(str, Enum):
    """What the node can currently say. Never what it may decide."""

    #: Deterministic explanations only. Always available, never removed.
    CORE_ONLY = "CORE ONLY"


@dataclass(frozen=True)
class ResourceEvidence:
    """What the resource gate needs to decide, both halves or neither (#68).

    The gate compares a declared memory need against the node's envelope
    **after the Core reserve**, so it needs two measured quantities: the
    reserve (`core_reserve.py`) and the envelope the node actually has. They
    are one argument because either alone is worse than neither -- an envelope
    without a reserve is the invented-threshold case `HG-05` exists to
    prevent, and a reserve without an envelope has nothing to subtract from.

    `envelope_mib` is what the node measured, not a class floor.
    `resource_profile.PROFILE_ORDER` names hardware classes, and
    `docs/capability-model.md` §2 is explicit that a class is never evidence
    that a capability fits.

    **No node this build runs on supplies one.** `core_reserve.load_reserve()`
    returns `None` everywhere, because no measurement has been taken and none
    ships -- see `docs/core-reserve-measurement.md`.
    """

    reserve: CoreReserve
    envelope_mib: int
    reserve_record_digest: str | None = None

    def __post_init__(self) -> None:
        if self.envelope_mib < 1:
            raise ValueError(
                "the envelope is not a positive quantity; a node that cannot "
                "say how much memory it has has not measured one"
            )


@dataclass(frozen=True)
class CognitionReading:
    """The published state, with an independent reason per dimension.

    `docs/mio-runtime.md` §8: a single summary state without reasons is not
    sufficient, because it hides which dimension failed. So the reasons are
    separate fields and each is set from its own evidence.
    """

    state: CognitionState
    resource_reason: str
    asset_reason: str
    trust_health_reason: str

    def blocks_deterministic_path(self) -> bool:
        """Always False, in every state, and asserted as such by the tests."""

        return False

    def as_event(self) -> dict:
        return {
            "event_type": "cognition.state",
            "state": self.state.value,
            "resource_reason": self.resource_reason,
            "asset_reason": self.asset_reason,
            "trust_health_reason": self.trust_health_reason,
            "providers": [],
        }


def read_cognition(
    *,
    profile: ResourceProfile,
    resources: Optional[ResourceEvidence] = None,
) -> CognitionReading:
    """What the cognition plane is right now: `CORE ONLY`, with its reasons.

    The function holds no state between calls, so a restart produces the
    same reading (`docs/mio-runtime.md` §7).
    """

    return CognitionReading(
        state=CognitionState.CORE_ONLY,
        resource_reason=_resource_reason(profile, resources),
        asset_reason=(
            "no local model provider is declared; deterministic explanations "
            "continue unchanged"
        ),
        trust_health_reason=(
            "no provider is running, so there is no health window to report; an "
            "absent provider is not an unhealthy one"
        ),
    )


def _resource_reason(profile: ResourceProfile, resources: Optional[ResourceEvidence]) -> str:
    if resources is None:
        return (
            f"envelope {profile.value!r}; headroom undecidable because the Core "
            "reserve is unmeasured for Nexus (docs/hardware-gates.md HG-05). The "
            "envelope is a hardware class and never evidence that a capability fits"
        )
    return (
        f"envelope {profile.value!r}, measured at {resources.envelope_mib} MiB; "
        f"Core reserve {resources.reserve.reserve_mib} MiB from "
        f"{resources.reserve.sample_count} samples over "
        f"{resources.reserve.duration_seconds}s by "
        f"{resources.reserve.harness_version}. Headroom is decidable and the "
        "envelope is still a hardware class, never evidence that a capability fits"
    )
