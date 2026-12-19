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
    later_changes: frozenset[str]
    last_wan_sample: str | None
    last_auth_sample: str | None
    guidance: str
    ap_evidence: str
    warning_seen: bool
    recurrence_seen: bool
    log_gap_seen: bool
    withdrawal_seen: bool


def describe(events) -> Display:
    """No grants, R4 verdicts, audit writes or recovery commands."""
    e = Event
    state = "starting"
    reason = first = pending = wan = auth = None
    later = set()
    hardware = {e.DEVICE_REMOVED, e.IDENTITY_CHANGED, e.BRIDGE_LEFT}
    changes = hardware | {e.WATCH_LOSS, e.WAN_CARRIER_LOST, e.WAN_RETURNED}
    ap = "unknown"
    warning = repeated = gap = withdrawn = False
    for item in events:
        if type(item) is not Event:
            raise ValueError("expected fixed event code")
        if item in (e.WAN_CARRIER_LOST, e.WAN_RETURNED):
            wan = item.name
        if reason is not None:
            if item in changes:
                later.add(item.name)
        elif state == "starting" and item is e.READY_OBSERVED:
            state = "ready_observed"
            pending = None
            later.clear()
        elif state == "starting" and item in (e.WAN_CARRIER_LOST, e.BRIDGE_LEFT):
            if pending:
                later.add(item.name)
            else:
                pending = item.name
        elif item in hardware or item in (e.START_DENIED, e.WATCH_LOSS,
                                          e.WAN_CARRIER_LOST):
            withdrawn = state == "ready_observed"
            if withdrawn and item is e.START_DENIED:
                raise ValueError("invalid startup sequence")
            first = pending or item.name
            if pending and item in changes:
                later.add(item.name)
            if item is e.WATCH_LOSS:
                state = "unavailable"
                reason = "observation_watch_unavailable"
            else:
                state = "commissioning_required"
                reason = "observation_identity_changed"

        if item in (e.AP_REPEAT_CONFIRMED, e.AP_SAME_ERROR_SUPPRESSED):
            repeated = True
            ap = "degradation_suspected"
        elif item is e.LOG_GAP:
            gap = True
            ap = "unknown"
        elif item is e.AP_WARNING:
            warning = True
            if not repeated and not gap:
                ap = "warning_seen"
        elif item in (e.AUTH_FAILED, e.AUTH_SUCCEEDED):
            auth = item.name

    guidance = ""
    if reason:
        guidance = "この起動中は観測停止。" if withdrawn else "起動時に観測を拒否。"
        if (any(x.name == first or x.name in later for x in hardware)
                or first == e.START_DENIED.name
                or (not withdrawn and state == "commissioning_required"
                    and wan == e.WAN_RETURNED.name)):
            guidance += ("機器・接続構成を確認。承認された再起動後も拒否が続く場合は"
                         "承認された役割確認手順へ。")
        elif e.WATCH_LOSS.name in later or state == "unavailable":
            guidance += "監視の欠測を確認し、承認された復旧手順に従う。"
        else:
            if first == e.WAN_CARRIER_LOST.name:
                guidance += "上流リンクの喪失を最初に観測。これだけを理由に役割を変更しない。"
            guidance += "復旧は承認された再起動手順に従う。"
    return Display(state, reason, first, frozenset(later), wan, auth, guidance,
                   ap, warning, repeated, gap, withdrawn)
