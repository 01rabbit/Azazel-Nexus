"""Synthetic operator audit replay. Never executes, suppresses or schedules an action."""
from dataclasses import dataclass

from lifecycle import Permit, Rollback, Trigger, reconcile, valid_lease
from management_path import Epoch, positive, valid_epoch


@dataclass(frozen=True)
class Request:
    permit: Permit
    challenge: int


@dataclass(frozen=True)
class Snapshot:
    epoch: Epoch
    at: int
    sequence: int
    verified: bool
    contained: bool
    clean: bool
    spent: tuple[Permit, ...] = ()


@dataclass(frozen=True)
class Session:
    request: Request
    accepted: Snapshot


def valid_history(s):
    challenges, approvals, actions = set(), set(), set()
    last = 0
    for p in s.spent:
        if (type(p) is not Permit or not valid_lease(p.lease)
                or not all(map(positive, (p.challenge, p.audit_sequence, p.consumed_by,
                                           p.issued, p.expiry)))
                or not p.lease.started <= p.issued < p.expiry <= p.lease.due
                or p.expiry - p.issued > 60 or p.operator_approved is not True
                or p.challenge_verified is not True or p.reapply_suppressed is not True
                or not p.audit_sequence < p.consumed_by <= s.sequence
                or p.consumed_by <= last or p.challenge in challenges
                or p.audit_sequence in approvals or p.audit_sequence in actions):
            return False
        last = p.consumed_by
        challenges.add(p.challenge)
        approvals.add(p.audit_sequence)
        actions.add(last)
    return True


def valid_snapshot(s):
    return (type(s) is Snapshot and valid_epoch(s.epoch) and positive(s.at) and positive(s.sequence)
            and s.verified is True and s.contained is True and s.clean is True
            and type(s.spent) is tuple and len(s.spent) <= 2048 and valid_history(s))


def begin(s, req):
    """Reconstruct a past acceptance. Caller must provide authenticated audit history."""
    if not valid_snapshot(s) or type(req) is not Request or not positive(req.challenge):
        return None
    p = req.permit
    if (type(p) is not Permit or not valid_lease(p.lease) or p.lease.epoch != s.epoch
            or not all(map(positive, (p.issued, p.expiry, p.audit_sequence, p.consumed_by)))
            or not p.lease.started <= p.issued <= s.at < p.expiry <= p.lease.due
            or p.expiry - p.issued > 60 or p.audit_sequence != s.sequence
            or p.consumed_by <= s.sequence or p.operator_approved is not True
            or p.challenge_verified is not True or p.reapply_suppressed is not True
            or not positive(p.challenge) or req.challenge != p.challenge
            or any(x.challenge == p.challenge or x.consumed_by >= s.sequence for x in s.spent)
            or len(s.spent) >= 2048):
        return None
    return Session(req, s)


def inspect(session, lease, current):
    """Any loss of freshness or lineage requires reconciliation, never an automatic grant."""
    if (type(session) is not Session or not valid_snapshot(current)
            or begin(session.accepted, session.request) is None or not valid_lease(lease)):
        return "unverified"
    initial = session.accepted
    p = session.request.permit
    if p.lease != lease:
        return "other_resource"
    if (current.epoch != initial.epoch or current.at < initial.at
            or current.sequence <= initial.sequence
            or current.spent[:len(initial.spent)] != initial.spent
            or current.spent.count(p) != 1):
        return "reconcile"
    if current.at >= p.expiry:
        return "expired_recheck"
    return "scoped_window"


def closeout(session, lease, current, before, record, after):
    state = inspect(session, lease, current)
    if state != "scoped_window":
        return state
    if type(record) is not Rollback or record.trigger is not Trigger.MANUAL:
        return "wrong_trigger"
    result = reconcile(lease, before, record, after, current.at, maintenance=session.request.permit)
    if result != "verified_release":
        return result
    if before.at < session.accepted.at or after.sequence > current.sequence:
        return "reconcile"
    return "manual_release_observed"
