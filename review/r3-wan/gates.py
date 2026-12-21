"""Offline evidence consistency only. Never grants activation or WAN access."""
CANDIDATE = "b19461f732a33b5f9f16a27adf6128be12ab25f2"
PRE = {"independent_console", "external_disconnected", "same_os_clone",
       "source_quiescent", "clone_recovery_verified", "verified_guard_sources",
       "storage_dependencies_verified", "unit_inventory_complete",
       "legacy_start_inhibited", "audit_prefix_held", "owner_scope_verified"}
POST = {"guard_bytes_attributes_links", "guard_active", "verify_live",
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
