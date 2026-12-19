"""Explain an offline protected-path trial without emitting raw attributes."""
from dataclasses import dataclass

from management_path import Sample, Step, Window, assess, positive, valid_epoch
from scope import Proposal, binding, classify, evaluate, matches, valid_endpoint

STAGES = ("association", "authentication", "address", "dns", "uplink", "ssh_first", "ssh_second")


@dataclass(frozen=True)
class Result:
    status: str
    observed: int
    stage: str
    reason: str


def inspect_path(inv, target, w, samples, proposal):
    """First incomplete stage only. Reject mixed epochs before interpreting failures."""
    scope = classify(inv, target, w)
    if scope != "separate_scope":
        return Result("unknown", 0, "context", scope)
    if (type(proposal) is not Proposal or not valid_endpoint(proposal.target)
            or proposal.target != target or not valid_endpoint(proposal.protected_endpoint)
            or proposal.protected_endpoint not in inv.management):
        return Result("unknown", 0, "context", "scope_mismatch")
    key = binding(proposal.protected_endpoint, target)
    if not matches(w.scope, key):
        return Result("unknown", 0, "context", "scope_mismatch")
    if assess(w, ()) != "incomplete":
        return Result("unknown", 0, "context", "invalid_window")
    if type(samples) is not tuple or len(samples) > len(STAGES):
        return Result("unknown", 0, "context", "invalid_samples")
    last = 0
    for i, step in enumerate((*Step, Step.SSH)):
        where = STAGES[i]
        if i >= len(samples):
            return Result("unknown", i, where, "missing")
        s = samples[i]
        if type(s) is not Sample or s.step is not step:
            return Result("unknown", i, where, "unexpected_stage")
        if not valid_epoch(s.epoch) or s.epoch != w.epoch or not matches(s.scope, key):
            return Result("unknown", i, where, "binding_changed")
        if not positive(s.at) or not last < s.at <= w.now or w.expires - s.at > 60:
            return Result("unknown", i, where, "invalid_time")
        last = s.at
        if type(s.success) is not bool:
            return Result("unknown", i, where, "missing_outcome")
        if not s.success:
            return Result("failed", i, where, "negative_sample")
        if step is Step.SSH:
            if s.pinned is not True or s.public_key is not True:
                return Result("stop", i, where, "identity_unverified")
            if (not positive(s.connection) or s.multiplexed is not False
                    or i == 6 and s.connection == samples[5].connection):
                return Result("unknown", i, where, "session_not_independent")
    if assess(w, samples) != "independent_sample":
        return Result("unknown", 0, "context", "assessment_disagrees")
    return Result("sample_complete", 7, "complete", evaluate(inv, target, w, samples, proposal))
