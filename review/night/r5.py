"""Review only. Sum evidenced continuous spans, never infer uptime between spans."""
from dataclasses import dataclass

CANDIDATE = "b19461f732a33b5f9f16a27adf6128be12ab25f2"


@dataclass(frozen=True)
class Span:
    commit: str
    boot: str  # anonymized label
    start: int  # UTC epoch seconds, after all recovery checks
    end: int
    elapsed: int  # independent monotonic duration
    first_seq: int
    last_seq: int
    planned_renewal: bool  # prior boundary was a documented approval reboot
    same_grants: bool
    services_healthy: bool
    gateway_ready: bool
    chain_valid: bool
    audit_continues: bool
    uninterrupted: bool
    wifi_fault: bool


def tally(spans):
    """Return credited seconds and remaining time. No automatic release decision."""
    seen = set()
    previous = None
    total = 0
    for s in spans:
        if not isinstance(s, Span) or s.commit != CANDIDATE:
            raise ValueError("candidate")
        if type(s.boot) is not str or not s.boot.strip() or s.boot in seen:
            raise ValueError("boot")
        if any(type(x) is not int or x < 0 for x in
               (s.start, s.end, s.elapsed, s.first_seq, s.last_seq)):
            raise ValueError("counter")
        if s.end <= s.start or s.elapsed != s.end - s.start or s.last_seq < s.first_seq:
            raise ValueError("span")
        if s.planned_renewal is not (previous is not None) or len(seen) >= 3:
            raise ValueError("reboot")
        if previous and (s.start <= previous.end or s.first_seq < previous.last_seq):
            raise ValueError("boundary")
        if any(v is not True for v in (s.same_grants, s.services_healthy,
                s.gateway_ready, s.chain_valid, s.audit_continues, s.uninterrupted)):
            raise ValueError("coverage")
        if s.wifi_fault is not False:
            raise ValueError("review #644")
        total += s.elapsed
        previous = s
        seen.add(s.boot)
    if not seen:
        raise ValueError("no evidence")
    return total, max(0, 48 * 3600 - total)
