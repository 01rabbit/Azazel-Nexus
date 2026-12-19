"""Offline R3 stop-condition rehearsal with synthetic inputs only."""
from layout_preflight import checked_plan

POLICY_LIMIT = 1 << 20


def _valid(value):
    return type(value) is bytes and 0 < len(value) <= POLICY_LIMIT and bool(value.strip())


def policy_gate(installed, packaged, *, attributes_match):
    """Compare exact bytes without emitting either input, paths or digests."""
    if not _valid(installed) or not _valid(packaged):
        return "missing_or_invalid_copy"
    if installed != packaged:
        return "policy_mismatch"
    if attributes_match is not True:
        return "attribute_check_incomplete"
    return "matched"


def upgrade_review(pair, snapshot, *, reference, budget, installed, packaged, attributes_match):
    """Check an upgrade rehearsal. Keep recovery capture independent of upgrade eligibility."""
    reason = policy_gate(installed, packaged, attributes_match=attributes_match)
    if reason != "matched":
        return {"decision": "BLOCK", "policy": reason}
    report = checked_plan(pair, snapshot, reference=reference, budget=budget)
    return {**report, "policy": reason}
