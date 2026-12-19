"""Offline release reconciliation. No mutation, commands or authorization.

One outcome says nothing about later admission. Check each new alert separately.
Wall attribution is not proof of the wall deadline. Manual and target-loss events
are proposed synthetic cases, not claims about current Edge trigger support.
"""
from dataclasses import dataclass
from enum import Enum

from management_path import Epoch, positive, valid_epoch


class Trigger(Enum):
    WALL = 5
    EXPIRY = 1
    TARGET_LOSS = 2
    REBOOT = 3
    MANUAL = 4


@dataclass(frozen=True)
class Lease:
    epoch: Epoch
    resource: int
    owner: int
    task: int
    started: int
    due: int
    scope: tuple[int, ...] = ()


@dataclass(frozen=True)
class Observation:
    current: Epoch
    lease: Lease
    sequence: int
    at: int
    present: bool
    listener: bool
    separated: bool
    exposure_blocked: bool
    audit: bool
    verified: bool
    management_reachable: bool | None = None


@dataclass(frozen=True)
class Rollback:
    lease: Lease
    current: Epoch
    trigger: Trigger
    sequence: int
    at: int
    succeeded: bool
    connections_clear: bool


def valid_lease(x):
    return (type(x) is Lease and valid_epoch(x.epoch)
            and all(map(positive, (x.resource, x.owner, x.task, x.started, x.due)))
            and type(x.scope) is tuple and len(x.scope) <= 138 and all(map(positive, x.scope))
            and x.started < x.due)


def sample_ok(x, lease):
    return (type(x) is Observation and valid_epoch(x.current)
            and valid_lease(x.lease) and x.lease == lease
            and positive(x.at) and positive(x.sequence)
            and all(type(v) is bool for v in (x.present, x.listener, x.separated,
                                             x.exposure_blocked, x.audit, x.verified))
            and x.audit and x.verified)


@dataclass(frozen=True)
class Permit:
    lease: Lease
    issued: int
    expiry: int
    audit_sequence: int
    operator_approved: bool
    challenge_verified: bool
    reapply_suppressed: bool
    consumed_by: int
    challenge: int


def approved(p, lease, before, record, after):
    return (type(p) is Permit and valid_lease(p.lease) and p.lease == lease
            and lease.epoch == before.current
            and all(map(positive, (p.issued, p.expiry, p.audit_sequence, p.consumed_by, p.challenge)))
            and p.issued <= before.at <= record.at <= after.at < p.expiry
            and p.expiry - p.issued <= 60
            and p.audit_sequence < before.sequence and p.consumed_by == record.sequence
            and p.operator_approved is True and p.challenge_verified is True
            and p.reapply_suppressed is True)


def reconcile(lease, before, record, after, now, *, maintenance=None):
    """Every time except the lease's is on the current boot's monotonic clock."""
    if not valid_lease(lease) or not positive(now):
        return "unknown"
    if not sample_ok(before, lease) or not sample_ok(after, lease):
        return "unverified"
    if before.sequence >= after.sequence or before.current != after.current or not before.at <= after.at <= now or now - after.at > 5:
        return "stale"
    if not before.exposure_blocked or not after.exposure_blocked:
        return "exposure_risk"
    reboot = before.current.boot != lease.epoch.boot
    if not reboot and (lease.epoch != before.current or before.at < lease.started):
        return "generation_conflict"
    if record is None:
        if not after.present:
            return "absence_unattributed"
        if reboot:
            return "orphan_review"
        if not after.listener or not after.separated:
            return "target_loss"
        return "past_due" if now >= lease.due else "lease_seen"
    if (type(record) is not Rollback or not valid_lease(record.lease) or record.lease != lease
            or not valid_epoch(record.current) or record.current != before.current
            or type(record.trigger) is not Trigger or not positive(record.sequence)
            or not positive(record.at) or not before.at <= record.at <= after.at
            or not before.sequence < record.sequence < after.sequence):
        return "record_conflict"
    if not before.present or after.present or record.succeeded is not True or record.connections_clear is not True:
        return "postcondition_failed"
    if reboot != (record.trigger is Trigger.REBOOT):
        return "wrong_boot"
    if record.trigger is Trigger.EXPIRY and record.at < lease.due:
        return "early"
    if record.trigger is Trigger.TARGET_LOSS and before.listener and before.separated:
        return "cause_unverified"
    if record.trigger is Trigger.MANUAL and not approved(maintenance, lease, before, record, after):
        return "approval_unverified"
    if record.trigger is Trigger.WALL:
        return "wall_attributed"
    return "verified_release"


def edge_outcome(trigger, expiry_clock, lease, before, record, after, now):
    """Compare a normalized record with both Edge clock fields, never infer an actor."""
    if type(trigger) is not str or trigger != "lease_expired" or type(expiry_clock) is not str:
        return "unknown"
    if expiry_clock in ("boot_invalid", "boot_unknown", "legacy"):
        return "orphan_review"
    expected = {"monotonic": Trigger.EXPIRY, "boot_changed": Trigger.REBOOT,
                "wall": Trigger.WALL}.get(expiry_clock)
    if expected is None or type(record) is not Rollback or record.trigger is not expected:
        return "record_conflict"
    return reconcile(lease, before, record, after, now)
