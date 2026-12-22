"""Offline evidence consistency only. Never grants activation or WAN access."""
CANDIDATE = "c6594f5df3f328d6ae2ec34f2d2802d9f456b42b"
PRE = {"role_digest_verified", "no_unreviewed_overrides", "independent_console", "external_disconnected", "same_os_clone",
       "source_quiescent", "clone_recovery_verified", "verified_guard_sources",
       "storage_dependencies_verified", "unit_inventory_complete",
       "legacy_start_inhibited", "audit_prefix_held", "owner_scope_verified"}
POST = {"actual_members_match", "effective_ssh_dependencies", "guard_bytes_attributes_links", "guard_active", "verify_live",
        "no_external_enforcer", "no_early_listeners", "protected_bridge_only",
        "protected_ssh_authenticated", "ui_loopback_only", "ipv4_wan_denied",
        "ipv6_wan_denied", "no_ssh_diversion", "lease_revocation_verified",
        "audit_prefix_verified", "monotonic_state_preserved"}


def review(candidate, before, verified, evidence, *, booted=False):
    if (candidate != CANDIDATE or type(booted) is not bool or type(before) is not int
            or type(verified) is not int or before not in (0, 18)
            or verified != (18 if booted else before)):
        raise ValueError("inconsistent image")
    keys = PRE | POST if booted else PRE
    if type(evidence) is not dict or set(evidence) != keys or any(
            v is not True for v in evidence.values()):
        raise ValueError("incomplete independent evidence")
    return "isolated boot reviewed" if booted else "offline prerequisites reviewed"


def recovery(*, booted, floor, prefix, state_same):
    """Choose a review path only. No result permits copying back a disk."""
    if type(booted) is not bool or prefix is not True or floor not in ("unchanged", "advanced"):
        return "isolate"
    if floor == "advanced":
        return "forward-only"
    if state_same is not True or booted:
        return "preserve-current-state"
    return "discard-unbooted-work-copy"
