"""Offline trial joining the AP, management, admission and audited release checks.

A trial covers one service and one lease. Observed interruption remains a finding
even when the later release succeeds. No file or network access.
"""
from dataclasses import dataclass

from diagnostics import inspect_path
from lifecycle import Trigger, Rollback, edge_outcome, reconcile, sample_ok, valid_lease
from maintenance import Snapshot, closeout
from management_path import positive


@dataclass(frozen=True)
class Finding:
    path: str
    decision: str
    incident: str
    release: str
    management: str = "unknown"


def replay(inventory, target, window, samples, proposal, lease, observations,
           record, now, *, source_trigger=None, clock=None, session=None, snapshot=None):
    path = inspect_path(inventory, target, window, samples, proposal)
    if path.status != "sample_complete" or path.reason != "candidate_only":
        return Finding(path.stage, path.reason, "unassessed", "unverified")

    def result(incident, release="unverified", management="unknown"):
        return Finding("complete", "candidate_only", incident, release, management)

    if (not valid_lease(lease) or lease.epoch != window.epoch
            or not positive(proposal.expected_owner) or not positive(proposal.expected_task)
            or lease.owner != proposal.expected_owner or lease.task != proposal.expected_task
            or lease.resource != target.service or lease.started != window.now
            or lease.scope != window.scope
            or lease.due != proposal.evidence.expires):
        return result("wrong_lease")
    if type(observations) is not tuple or not 2 <= len(observations) <= 4096:
        return result("incomplete")
    if not positive(now):
        return result("unknown_time")
    previous = None
    # incident concerns the target, management concerns protected-route samples.
    incident = "none_observed"
    management = "samples_present"
    for item in observations:
        if not sample_ok(item, lease):
            return result("invalid_evidence")
        if item.current != lease.epoch or item.at < lease.started or item.at > now:
            return result("epoch_or_time_conflict")
        if previous is not None:
            if item.sequence <= previous.sequence or item.at < previous.at:
                return result("order_conflict")
            if not previous.present:
                return result("reappeared" if item.present else "ambiguous_absence")
        if not item.exposure_blocked:
            return result("exposure_risk")
        if item.present and (not item.listener or not item.separated):
            incident = "target_loss"
        if item.management_reachable is False:
            management = "loss_seen"
        elif item.management_reachable is not True and management != "loss_seen":
            management = "unknown"
        previous = item
    before, after = observations[-2:]
    if not observations[0].present:
        return result("missing_initial_rule")
    if record is None:
        outcome = reconcile(lease, before, None, after, now)
    elif type(record) is not Rollback:
        return result("invalid_record")
    elif record.trigger is Trigger.MANUAL:
        if source_trigger is not None or clock is not None or snapshot is None or type(snapshot) is not Snapshot:
            return result("manual_conflict")
        if snapshot.at != now:
            return result("manual_conflict")
        outcome = closeout(session, lease, snapshot, before, record, after)
    elif record.trigger is Trigger.TARGET_LOSS and source_trigger is None and clock is None:
        outcome = reconcile(lease, before, record, after, now)
    else:
        outcome = edge_outcome(source_trigger, clock, lease, before, record, after, now)
    return result(incident, outcome, management)
