"""Review only. Sum evidenced monotonic spans; never infer uptime between spans."""
from dataclasses import dataclass

CANDIDATE = "b19461f732a33b5f9f16a27adf6128be12ab25f2"
TARGET = 48 * 3600


@dataclass(frozen=True)
class Span:
    commit: str
    boot: str
    start: int
    end: int
    elapsed: int
    first_seq: int
    last_seq: int
    planned_renewal: bool
    same_grants: bool
    services_healthy: bool
    gateway_ready: bool
    chain_valid: bool
    audit_continues: bool
    uninterrupted: bool
    wifi_fault: bool


@dataclass(frozen=True)
class Tally:
    credited_seconds: int
    remaining_seconds: int
    planned_renewals: int
    renewal_complete: bool
    excluded_gap_seconds: int


def tally(spans):
    """Return conservative accounting facts only. No automatic release decision."""
    seen = set()
    previous = None
    total = 0
    gaps = 0
    renewals = 0
    for s in spans:
        if not isinstance(s, Span) or s.commit != CANDIDATE:
            raise ValueError("candidate")
        if type(s.boot) is not str or not s.boot.strip() or s.boot in seen:
            raise ValueError("boot")
        if any(type(x) is not int or x < 0 for x in
               (s.start, s.end, s.elapsed, s.first_seq, s.last_seq)):
            raise ValueError("counter")
        wall = s.end - s.start
        tolerance = max(5, s.elapsed // 1000)
        if wall <= 0 or s.elapsed <= 0 or abs(wall - s.elapsed) > tolerance:
            raise ValueError("span")
        if s.last_seq < s.first_seq:
            raise ValueError("span")
        if s.planned_renewal is not (previous is not None) or len(seen) >= 3:
            raise ValueError("reboot")
        if previous:
            if s.start <= previous.end or s.first_seq != previous.last_seq + 1:
                raise ValueError("boundary")
            gaps += s.start - previous.end
            renewals += 1
        if any(v is not True for v in (s.same_grants, s.services_healthy,
                s.gateway_ready, s.chain_valid, s.audit_continues, s.uninterrupted)):
            raise ValueError("coverage")
        if s.wifi_fault is not False:
            raise ValueError("review #644")
        total += min(s.elapsed, wall)
        previous = s
        seen.add(s.boot)
    if not seen:
        raise ValueError("no evidence")
    return Tally(total, max(0, TARGET - total), renewals, renewals == 2, gaps)
