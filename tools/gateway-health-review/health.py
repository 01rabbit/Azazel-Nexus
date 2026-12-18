"""Offline display model. One ordered evidence window within one boot."""
from dataclasses import dataclass
from enum import Enum, auto


class Event(Enum):
    READY_OBSERVED = auto()
    START_DENIED = auto()
    WAN_CARRIER_LOST = auto()
    WAN_RETURNED = auto()
    DEVICE_REMOVED = auto()
    IDENTITY_CHANGED = auto()
    BRIDGE_LEFT = auto()
    WATCH_LOSS = auto()
    AP_WARNING = auto()
    AP_REPEAT_CONFIRMED = auto()
    AP_SAME_ERROR_SUPPRESSED = auto()
    OTHER_ROLE_WARNING = auto()
    UNATTRIBUTED_WARNING = auto()
    LOG_GAP = auto()
    AUTH_FAILED = auto()
    AUTH_SUCCEEDED = auto()


@dataclass(frozen=True)
class Display:
    observation: str
    reason: str | None
    first_change: str | None
    guidance: str
    ap_evidence: str
    recurrence_seen: bool
    log_gap_seen: bool
    withdrawal_seen: bool


def describe(events) -> Display:
    """No grants, R4 verdicts, audit writes or recovery commands."""
    e = Event
    state = "starting"
    reason = first = None
    ap = "unknown"
    repeated = gap = False
    for item in events:
        if type(item) is not Event:
            raise ValueError("expected fixed event code")
        if state == "starting":
            if item is e.READY_OBSERVED:
                state = "ready_observed"
            elif item is e.START_DENIED or item is e.WATCH_LOSS:
                state = "startup_failed"
        elif state == "ready_observed":
            if item is e.START_DENIED:
                raise ValueError("invalid startup sequence")
            if item is e.WATCH_LOSS:
                state = "unavailable"
                reason = "observation_watch_unavailable"
                first = item.name
            elif item in (e.WAN_CARRIER_LOST, e.DEVICE_REMOVED,
                          e.IDENTITY_CHANGED, e.BRIDGE_LEFT):
                state = "commissioning_required"
                reason = "observation_identity_changed"
                first = item.name

        if item in (e.AP_REPEAT_CONFIRMED, e.AP_SAME_ERROR_SUPPRESSED):
            repeated = True
            ap = "degradation_suspected"
        elif item is e.LOG_GAP:
            gap = True
            ap = "unknown"
        elif item is e.AP_WARNING:
            if ap != "degradation_suspected":
                ap = "warning_seen"
        elif item in (e.AUTH_FAILED, e.AUTH_SUCCEEDED):
            if ap not in ("degradation_suspected", "warning_seen"):
                ap = item.name

    guidance = ""
    if first is not None:
        guidance = "この起動中は観測停止。復旧は承認された再起動手順に従う。"
        if first == e.WAN_CARRIER_LOST.name:
            guidance = ("上流リンクの喪失を最初に観測。これだけを理由に役割を変更しない。"
                        + guidance)
    return Display(state, reason, first, guidance, ap, repeated, gap, first is not None)
