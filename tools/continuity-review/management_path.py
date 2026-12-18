"""Synthetic continuity checks. No reader, credential handling or runtime grant."""
from dataclasses import dataclass, replace
from enum import Enum

from continuity import Evidence, review


class Step(Enum):
    ASSOCIATED = 1
    AUTHENTICATED = 2
    ADDRESS = 3
    DNS = 4
    UPLINK = 5
    SSH = 6


@dataclass(frozen=True)
class Epoch:
    boot: int
    policy: int
    topology: int
    endpoint: int
    observer: int


@dataclass(frozen=True)
class Sample:
    step: Step
    epoch: Epoch
    at: int
    success: bool
    connection: int = 0
    pinned: bool = False
    public_key: bool = False
    multiplexed: bool = False
    scope: tuple[int, ...] = ()


@dataclass(frozen=True)
class Window:
    epoch: Epoch
    now: int
    expires: int
    signed_roles: bool
    trusted_observer: bool
    continuous: bool
    local_recovery: bool
    protected: frozenset[int]
    affected: frozenset[int]
    scope: tuple[int, ...] = ()


def positive(n):
    return type(n) is int and 0 < n < 2**63


def valid_epoch(e):
    return type(e) is Epoch and all(positive(n) for n in vars(e).values())


def assess(w, samples):
    """Synthetic monotonic seconds. Unknown or ambiguous observations veto eligibility."""
    if type(w) is not Window or not valid_epoch(w.epoch):
        return "invalid_context"
    if not all(v is True for v in (w.signed_roles, w.trusted_observer, w.continuous, w.local_recovery)):
        return "authority_or_continuity_missing"
    if not positive(w.now) or not positive(w.expires) or w.now >= w.expires:
        return "expired"
    for group in (w.protected, w.affected):
        if type(group) is not frozenset or not group or not all(map(positive, group)):
            return "unknown_dependencies"
    if not w.protected.isdisjoint(w.affected):
        return "shared_dependency"
    expected = (*Step, Step.SSH)
    if type(samples) is not tuple or len(samples) != len(expected):
        return "incomplete"
    last = 0
    for step, s in zip(expected, samples):
        if type(s) is not Sample or s.step is not step or s.success is not True:
            return "step_failed"
        if not valid_epoch(s.epoch) or s.epoch != w.epoch:
            return "generation_changed"
        if not positive(s.at) or not last < s.at <= w.now or w.expires - s.at > 60:
            return "invalid_time"
        last = s.at
        if step is Step.SSH and not (
            positive(s.connection) and s.pinned is True and s.public_key is True
            and s.multiplexed is False
        ):
            return "ssh_unverified"
    if samples[-1].connection == samples[-2].connection:
        return "session_reused"
    return "independent_sample"


def admission(e, w, samples):
    if type(e) is not Evidence or type(w) is not Window:
        return "unknown"
    if (not valid_epoch(w.epoch) or type(e.binding) is not tuple
            or not all(map(positive, e.binding)) or e.binding != tuple(vars(w.epoch).values())):
        return "unknown"
    ok = assess(w, samples) == "independent_sample"
    if not positive(e.expires) or not positive(w.expires) or e.expires > w.expires:
        ok = False
    # A verified path is necessary, never sufficient. Preserve prior vetoes.
    return review(replace(e, verified_path=ok and e.verified_path is True,
                          independent_management=ok and e.independent_management is True), w.now)
