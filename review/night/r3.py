"""Synthetic R3 migration/recovery evidence checks. Never operates on a host."""
from dataclasses import dataclass
import re

CANDIDATE = "b19461f732a33b5f9f16a27adf6128be12ab25f2"
NEW_EDGE = ("0.2.4", "sha256:4e55280ba36df0eeeab757f279f33beeafd6f75e7f21673ba0e46978fd28a3c6")
STAGES = ("pre_migration", "pre_restore", "post_recovery")


@dataclass(frozen=True)
class Point:
    stage: str
    commit: str
    edge: tuple
    boot: str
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


def valid_edge(edge):
    return (isinstance(edge, tuple) and len(edge) == 2 and edge[0] == "0.2.3"
            and re.fullmatch(r"sha256:[0-9a-f]{64}", edge[1]))


def review(points, *, approved_old_edge):
    """Return normalized synthetic evidence; this is not an R3 pass."""
    if not valid_edge(approved_old_edge):
        raise ValueError("approved old edge")
    if len(points) != 3 or tuple(p.stage for p in points) != STAGES:
        raise ValueError("checkpoints")
    for p in points:
        if not isinstance(p, Point) or p.commit != CANDIDATE or p.synthetic is not True:
            raise ValueError("identity")
        if type(p.boot) is not str or not p.boot.strip():
            raise ValueError("boot")
        if p.web_ports != (80, 8080) or p.wan_denied is not True:
            raise ValueError("boundary")
        if p.edge not in (approved_old_edge, NEW_EDGE):
            raise ValueError("edge")
        counters = (p.generation, p.approval_seq, p.security_epoch, p.time_floor,
                    p.audit_seq, p.monotonic_clock)
        if any(type(v) is not int or v < 0 for v in counters):
            raise ValueError("counter")
        if not p.audit_head or p.audit_verified is not True:
            raise ValueError("audit")
    if (points[0].edge != approved_old_edge or points[1].edge != approved_old_edge
            or points[2].edge != NEW_EDGE):
        raise ValueError("migration")
    for before, after in zip(points, points[1:]):
        if any(b > a for b, a in zip(
                (before.generation, before.approval_seq, before.security_epoch,
                 before.time_floor, before.audit_seq),
                (after.generation, after.approval_seq, after.security_epoch,
                 after.time_floor, after.audit_seq))):
            raise ValueError("rollback")
        if before.boot == after.boot and after.monotonic_clock < before.monotonic_clock:
            raise ValueError("same-boot clock rollback")
        if after.prior_head_preserved is not True or after.audit_seq < before.audit_seq:
            raise ValueError("audit continuity")
    return {
        "candidate": CANDIDATE, "edge_before": approved_old_edge,
        "edge_after": NEW_EDGE, "web_only": True, "wan_denied": True,
        "audit_preserved": True, "synthetic_only": True,
    }
