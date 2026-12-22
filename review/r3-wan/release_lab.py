"""Synthetic C-double-prime handoff. No deployment or approval."""
from dataclasses import dataclass
from pathlib import Path
import sys
from gates import CANDIDATE

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from release_soak import count, TARGET
sys.path.pop(0)

EDGE_DIGEST = "4e55280ba36df0eeeab757f279f33beeafd6f75e7f21673ba0e46978fd28a3c6"

@dataclass(frozen=True)
class Tally:
    credited_seconds: int
    remaining_seconds: int
    planned_renewals: int
    renewal_complete: bool
    excluded_gap_seconds: int


def tally(record):
    """Use the exact release tool's schema, evidence flags and renewal rules."""
    seconds, renewed = count(record, CANDIDATE)
    items = record["intervals"]
    gaps = sum(b["start"] - a["end"] for a, b in zip(items, items[1:]))
    return Tally(seconds, max(0, TARGET - seconds), len(items) - 1, renewed, gaps)


BUNDLE = "99263bc0d14e576bbec4aa3a0e4e19f96d8f587fc3abd1a58d83516cdfe88ff7"


@dataclass(frozen=True)
class Install:
    commit: str
    bundle: str
    edge: str
    edge_digest: str
    boot: int
    finished: int
    audit_seq: int
    audit_continues: bool
    verified: bool
    synthetic: bool


@dataclass(frozen=True)
class Loop:
    commit: str
    boot: int
    start: int
    finish: int
    trace: str
    intake_trace: str
    intake_digest: str
    incident_digest: str
    incident: str
    explained: str
    status: str
    ui: str
    audit: str
    before: int
    recorded: int
    after: int
    outside_confirmed: bool
    audit_verified: bool
    no_delivery_loss: bool
    synthetic: bool


def label(x):
    return type(x) is str and bool(x) and x.strip() == x


def counters(*items):
    return all(type(i) is int and i >= 0 for i in items)


def handoff(installed, spans, event):
    """Check synthetic evidence links only. No activation, release or R5 pass."""
    result = tally(spans)
    items = spans["intervals"]
    if (type(installed) is not Install or installed.synthetic is not True
            or installed.verified is not True or installed.commit != CANDIDATE
            or installed.edge_digest != EDGE_DIGEST or installed.bundle != BUNDLE or installed.edge != "0.2.4"
            or not counters(installed.boot, installed.finished, installed.audit_seq)
            or installed.finished > items[0]["start"] or installed.boot != items[0]["boot"]
            or installed.audit_seq > items[0]["audit_start"]
            or installed.audit_continues is not True):
        raise ValueError("install checkpoint")
    if (type(event) is not Loop or event.commit != CANDIDATE or event.synthetic is not True
            or event.outside_confirmed is not True or event.audit_verified is not True
            or event.no_delivery_loss is not True):
        raise ValueError("loop evidence")
    if (not label(event.trace) or event.trace != event.intake_trace
            or not label(event.intake_digest) or event.intake_digest != event.incident_digest
            or not label(event.incident) or not all(x == event.incident for x in
            (event.explained, event.status, event.ui, event.audit))):
        raise ValueError("broken linkage")
    if not counters(event.boot, event.start, event.finish, event.before, event.recorded, event.after):
        raise ValueError("invalid bounds")
    if not any(s["boot"] == event.boot and s["start"] <= event.start <= event.finish <= s["end"]
               and s["runtime"] == s["end"] - s["start"]
               and s["audit_start"] <= event.before < event.recorded <= event.after <= s["audit_end"]
               for s in items):
        raise ValueError("outside coverage or no fresh audit")
    return result


@dataclass(frozen=True)
class Advice:
    incident: str
    handed_off: bool
    generated: bool
    visible: bool
    method: str
    reason: str
    capability_effect: str
    can_enforce: bool


def correlate(event, references, advice):
    """Supplementary synthetic R4 linkage. Not an additional release gate."""
    if type(event) is not Loop or event.synthetic is not True or event.commit != CANDIDATE:
        raise ValueError("identity")
    if not label(event.incident) or not label(event.incident_digest):
        raise ValueError("reference")
    stages = {"edge", "intake", "explanation", "status", "ui", "audit", "mio"}
    if type(references) is not dict or set(references) != stages or any(
            not label(v) or v != event.incident_digest for v in references.values()):
        raise ValueError("evidence linkage")
    if (type(advice) is not Advice or advice.incident != event.incident
            or advice.can_enforce is not False
            or not all(type(v) is bool for v in
                       (advice.handed_off, advice.generated, advice.visible))
            or not label(advice.capability_effect) or type(advice.reason) is not str):
        raise ValueError("advisory linkage")
    if advice.generated:
        if not advice.handed_off or advice.method not in ("deterministic", "fallback"):
            raise ValueError("advisory generation")
    elif advice.visible or advice.method != "none":
        raise ValueError("advisory presentation")
    if (not advice.visible or advice.method == "fallback") and not label(advice.reason):
        raise ValueError("missing reason")
    if advice.visible:
        return "VISIBLE"
    if advice.generated:
        return "NOT_VISIBLE"
    return "HANDOFF_ONLY" if advice.handed_off else "NO_HANDOFF"


def linked_review(installed, spans, event, references, advice):
    """Return time accounting and a separate description of M.I.O. evidence."""
    return handoff(installed, spans, event), correlate(event, references, advice)
