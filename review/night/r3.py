"""Synthetic R3 migration/recovery evidence checks. Never operates on a host."""
from dataclasses import dataclass

CANDIDATE = "b19461f732a33b5f9f16a27adf6128be12ab25f2"
OLD_EDGE = ("0.2.3", "sha256:adef78e14f6dd431ba87846a63ec5cdc58b05a9059547491c67e3a0b47381b5b")
NEW_EDGE = ("0.2.4", "sha256:4e55280ba36df0eeeab757f279f33beeafd6f75e7f21673ba0e46978fd28a3c6")
STAGES = ("pre_migration", "pre_restore", "post_recovery")


@dataclass(frozen=True)
class Point:
    stage: str
    commit: str
    edge: tuple
    web_ports: tuple
    wan_denied: bool
    synthetic: bool
    generation: int
    approval_seq: int
    security_epoch: int
    time_floor: int
    audit_seq: int
    audit_head: str
    prior_head_preserved: bool
    audit_verified: bool
    monotonic_clock: int


def review(points):
    """Return normalized synthetic evidence; this is not an R3 pass."""
    if len(points) != 3 or tuple(p.stage for p in points) != STAGES:
        raise ValueError("checkpoints")
    for p in points:
        if not isinstance(p, Point) or p.commit != CANDIDATE or p.synthetic is not True:
            raise ValueError("identity")
        if p.web_ports != (80, 8080) or p.wan_denied is not True:
            raise ValueError("boundary")
        if p.edge not in (OLD_EDGE, NEW_EDGE):
            raise ValueError("edge")
        counters = (p.generation, p.approval_seq, p.security_epoch, p.time_floor,
                    p.audit_seq, p.monotonic_clock)
        if any(type(v) is not int or v < 0 for v in counters):
            raise ValueError("counter")
        if not p.audit_head or p.audit_verified is not True:
            raise ValueError("audit")
    if points[0].edge != OLD_EDGE or points[1].edge != OLD_EDGE or points[2].edge != NEW_EDGE:
        raise ValueError("migration")
    for before, after in zip(points, points[1:]):
        if any(b > a for b, a in zip(
                (before.generation, before.approval_seq, before.security_epoch,
                 before.time_floor, before.audit_seq, before.monotonic_clock),
                (after.generation, after.approval_seq, after.security_epoch,
                 after.time_floor, after.audit_seq, after.monotonic_clock))):
            raise ValueError("rollback")
        if after.prior_head_preserved is not True or after.audit_seq < before.audit_seq:
            raise ValueError("audit continuity")
    return {
        "candidate": CANDIDATE,
        "edge_before": OLD_EDGE[0],
        "edge_after": NEW_EDGE[0],
        "web_only": True,
        "wan_denied": True,
        "audit_preserved": True,
        "synthetic_only": True,
    }
