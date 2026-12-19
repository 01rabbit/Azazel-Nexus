"""Offline contract oracle. No production authority, commands, addresses or secrets."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Evidence:
    # All assertions belong to one verified epoch and a single scoped resource.
    fresh: bool = False
    independent_management: bool = False
    verified_path: bool = False  # For AP, only the same-client ap_path result.
    protected_path: bool = False
    plane_disjoint: bool = False
    separated: bool = False
    listening: bool = False
    edge_decision: bool = False
    live_rule: bool = False
    owner_bound: bool = False
    boot_changed: bool = False
    contained: bool = False
    manual: bool = False
    approved: bool = False
    audit_ready: bool = False
    suppressed: bool = False
    absence_verified: bool = False
    release_record: bool = False
    expires: int = 0
    scope: tuple[int, ...] = ()
    binding: tuple[int, ...] = ()


def review(e, now):
    if type(e) is not Evidence or type(now) is not int or now < 0:
        return "unknown"
    if any(type(v) is not bool for k, v in vars(e).items() if k not in ("expires", "binding", "scope")):
        return "unknown"
    if type(e.expires) is not int or not e.fresh:
        return "unknown"
    if e.live_rule and e.absence_verified:
        return "conflict"
    if e.live_rule and (e.boot_changed or not e.owner_bound):
        return "orphan_review"
    if e.boot_changed:
        return "reconcile"
    isolated = e.verified_path and e.plane_disjoint and not e.protected_path and e.independent_management
    target = e.separated and e.listening
    if e.live_rule:
        if not isolated or not target or now >= e.expires or e.manual or e.suppressed:
            if not e.contained or not e.audit_ready:
                return "containment_required"
            if e.manual and not (e.approved and e.suppressed):
                return "approval_required"
            return "edge_release_review"
        return "observed_lease"
    if e.release_record:
        return "release_confirmed" if e.audit_ready and e.owner_bound and e.absence_verified and e.contained else "unverified"
    if e.protected_path:
        return "protected" if e.verified_path and e.independent_management else "excluded_unverified"
    if not isolated:
        return "console_required"
    if not (target and e.edge_decision and e.audit_ready and e.contained and e.absence_verified
            and e.expires > now and not e.suppressed and not e.manual):
        return "hold"
    return "prerequisites_only"


def ap_path(*checks):
    """Same-client association, authentication, DHCP, DNS, uplink, pinned SSH twice."""
    return len(checks) == 7 and all(x is True for x in checks)
