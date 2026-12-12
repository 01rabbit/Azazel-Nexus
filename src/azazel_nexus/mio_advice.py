"""M.I.O. advice records (ADR-0030 D3, D4): advice for the operator, no authority.

The advice unit (`azazel_nexus_runtime.mio_advised`) asks M.I.O.'s
`AssistantCore` about one Edge incident the explainer has already validated,
with the verified Knowledge Lite rows the incident names. M.I.O. compiles
every prompt, validates every model answer and falls back to its own
model-free path (ADR-0022 Decision 0). This module is the Nexus side of what
comes back, and only that:

- the Fabric payloads the loop protocol admits (`edge_claim`,
  `knowledge_claim`, `situation_frame`, `advisory_result`), built from closed
  fields: no address, no evidence digest, no raw event text, no timestamp
  from the event;
- the ledger event (`advice_event`), labelled `advice-only` with
  `authority: none`, which names the route used, the model and its digest when
  one answered, and the fallback reason when none did;
- the strict reader of that event and the status snapshot built from it
  (`status_snapshot`, read back by `read_status_snapshot` for `status` and the
  console, ADR-0030 D9), with ADR-0022's value check: every port and address
  the advice writes that its input does not carry is listed as unverified.

Nothing here can reach Edge, intake, the explainer or any enforcement path:
the package imports no transport (`tests/unit/test_boundary_static.py`), and
the advice is a record a person reads. Model text is untrusted: bounded,
stripped of control characters, never executed and never parsed for commands.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import unicodedata
from typing import Any

__all__ = [
    "ADVICE_EVENT",
    "ADVICE_REFUSALS",
    "ADVICE_REFUSED_EVENT",
    "AUTHORITY",
    "DISPLAY_LABEL_MODEL",
    "DISPLAY_LABEL_NONE",
    "EDGE_NOTICE",
    "FALLBACK_REASONS",
    "LABEL",
    "MODEL_FREE_REF",
    "NODE_ID",
    "ROUTES",
    "SCHEMA",
    "STATUS_BYTES",
    "STATUS_LATEST",
    "STATUS_SCHEMA",
    "STATUS_STALE_S",
    "AdviceRefused",
    "advice_event",
    "advisory_result",
    "clean",
    "edge_claim",
    "knowledge_claim",
    "project_assistance",
    "read_advice_event",
    "read_status_snapshot",
    "situation_frame",
    "status_entry",
    "status_snapshot",
    "unverified_values",
    "values_in",
]

SCHEMA = "azazel-nexus/mio-advice/v1"
#: v2 (ADR-0030 slice 2): the shape `status` and the console read. v1 was
#: written by slice 1 only and never read by anything; `read_status_snapshot`
#: refuses it, and the unit rewrites the file every poll.
STATUS_SCHEMA = "azazel-nexus/mio-advice-status/v2"
ADVICE_EVENT = "mio.advice"
#: An incident the unit could not advise on (no Fabric, M.I.O. missing, the
#: frame refused); recorded so that "no advice" is never silent.
ADVICE_REFUSED_EVENT = "mio.advice.refused"
#: Why an incident got no advice at all. Closed.
ADVICE_REFUSALS = ("fabric_unavailable", "mio_unavailable", "frame_refused",
                   "claims_refused", "advisory_refused", "advice_refused")
LABEL = "advice-only"
AUTHORITY = "none"
DISPLAY_LABEL_MODEL = "AI 助言（M.I.O. 経由・端末内モデル・未検証）"
DISPLAY_LABEL_NONE = "決定論の案内（M.I.O.・モデルなし）"
EDGE_NOTICE = "助言のみ。判断と実施は Edge が行い、Nexus は何も実行しません。"

#: `none`: M.I.O.'s model-free path answered. `local`: a pinned model on
#: loopback answered through M.I.O. There is no external route (ADR-0014).
ROUTES = ("none", "local")

#: Why the model-free path answered. Closed: a reader refuses any other word.
FALLBACK_REASONS = (
    "no_model_pins",            # no pin file: deny by default (ADR-0030 D4)
    "model_pins_refused",       # not root-owned, a link, malformed, unknown model
    "model_off_by_operator",    # the operator chose no model on the console (ADR-0028 D6 c)
    "model_settings_refused",   # the operator's settings file is refused, or names an unpinned model
    "model_host_unavailable",   # nothing answers on the loopback port
    "model_not_installed",      # the host lists no pinned model
    "model_digest_mismatch",    # the host's digest is not the pinned one
    "model_timeout",
    "model_reply_refused",      # malformed, oversized or incomplete reply
    "model_answer_rejected",    # M.I.O. rejected the model's answer
    "model_call_budget",        # more calls than M.I.O.'s tasks need
)

#: The `model_ref` of an advisory result that no model produced.
MODEL_FREE_REF = "azazel-mio:model-free"
#: Not a host identity: Fabric requires a node id, and a serial, MAC or asset
#: id must never be one (AGENTS.md).
NODE_ID = "nexus-local"

_INCIDENT = re.compile(r"inc-[0-9a-f]{16}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_MODEL = re.compile(r"[a-z0-9][a-z0-9._:-]{0,63}")
MAX_ITEM_CHARS = 360
MAX_ITEMS = 8


class AdviceRefused(ValueError):
    """A ledger event that is not an advice record of this build."""


def clean(text: Any, limit: int = MAX_ITEM_CHARS) -> str:
    """Untrusted text as one display line: no control characters, bounded."""
    if not isinstance(text, str):
        return ""
    text = unicodedata.normalize("NFKC", text[: limit * 2])
    text = "".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in text)
    return " ".join(text.split())[:limit]


def _trace(incident_id: str) -> str:
    return f"mio-{incident_id[4:]}-advice"


def edge_claim(row: dict) -> dict:
    """Edge's decision as Edge Core reported it, as a Fabric `Claim` payload."""
    return {
        "schema_version": "mio-claim/v0.1",
        "claim_id": row["incident_id"] + ":edge",
        "statement": f"Edge would {row['edge_would']}; policy_reason={row['policy_reason']}",
        "source": "deterministic_core",
        "limitations": ["edge_decision_as_reported", "execution_not_known_to_nexus"],
    }


def knowledge_claim(incident_id: str, ref: Any) -> dict:
    """One verified Knowledge Lite row as a Fabric `Claim` payload."""
    statement = clean(ref.name, 256) + (f": {clean(ref.summary, 1024)}" if ref.summary else "")
    return {
        "schema_version": "mio-claim/v0.1",
        "claim_id": f"{incident_id}:knowledge:{ref.technique_id}",
        "statement": statement or ref.technique_id,
        "source": "knowledge_advisory",
        "input_refs": [ref.bundle_digest],
        "freshness": ref.freshness,
        "limitations": [f"generation={ref.generation}", f"as_of={ref.as_of}",
                        f"trust_check={ref.trust_check}"],
    }


def situation_frame(row: dict, *, created_at: str, deadline_ms: int, techniques: list,
                    knowledge_state: str) -> dict:
    """The local situation M.I.O. is asked about, as a Fabric `SituationFrame` payload.

    Closed fields of the explainer's validated row only. Edge's decision is
    written as "Edge would ...": Nexus does not know whether it was carried out.
    """
    ident = row["incident_id"]
    return {
        "schema_version": "mio-situation-frame/v0.1",
        "frame_id": f"{_trace(ident)}:frame",
        "product": "azazel-nexus",
        "node_id": NODE_ID,
        "trace_id": _trace(ident),
        "created_at": created_at,
        "deadline_budget_ms": deadline_ms,
        "privacy_class": "internal",
        "content": {
            "incident_id": ident,
            "state": row["state"],
            "count": row["count"],
            "most_severe": row["most_severe"],
            "edge_would": row["edge_would"],
            "policy_reason": row["policy_reason"],
            "technique_ids": list(row["technique_ids"]),
            "knowledge_techniques": list(techniques),
            "knowledge_state": knowledge_state,
        },
        "limitations": ["advice_only", "edge_decides", "addresses_not_included"],
    }


def project_assistance(assistance: dict) -> dict:
    """The parts of M.I.O.'s `Assistance` an operator sees, bounded.

    The pinned azazel-mio publishes hypotheses (each with its missing
    evidence), unknowns and next checks; the evidence gaps are the
    hypotheses' missing evidence plus M.I.O.'s unknowns, and the
    recommendations are its next checks (as ADR-0022 Decision 0 records).
    """
    hypotheses, gaps = [], []
    for item in (assistance.get("hypotheses") or [])[:4]:
        if not isinstance(item, dict):
            continue
        statement = clean(item.get("statement"))
        if not statement:
            continue
        missing = [clean(m, 160) for m in (item.get("missing_evidence") or [])[:MAX_ITEMS]]
        hypotheses.append({"statement": statement, "missing_evidence": [m for m in missing if m]})
        gaps += missing
    gaps += [clean(u, 160) for u in (assistance.get("unknowns") or []) if u != "MODEL_NOT_AVAILABLE"]
    gaps = [g for i, g in enumerate(gaps) if g and g not in gaps[:i]][:12]
    checks = [clean(c) for c in (assistance.get("next_checks") or [])[:6]]
    return {"hypotheses": hypotheses, "evidence_gaps": gaps,
            "recommendations": [c for c in checks if c]}


def _narrative(projected: dict) -> str:
    lines = [EDGE_NOTICE]
    if projected["hypotheses"]:
        lines.append("仮説:")
        lines += [f"- {h['statement']}" for h in projected["hypotheses"]]
    if projected["recommendations"]:
        lines.append("推奨する確認:")
        lines += [f"- {r}" for r in projected["recommendations"]]
    if projected["evidence_gaps"]:
        lines.append("不足している根拠:")
        lines += [f"- {g}" for g in projected["evidence_gaps"]]
    return "\n".join(lines)[:8192]


def advisory_result(row: dict, *, frame_id: str, produced_at: str, projected: dict,
                    route_used: str, model: str | None, digest: str | None,
                    claims: list, fallback_reason: str | None) -> dict:
    """M.I.O.'s answer as a Fabric `AdvisoryResult` payload.

    `claims` are the admitted Edge and Knowledge claims; the hypotheses and
    checks are added here, sourced `local_model` with the model's name when a
    model answered and `deterministic_core` when M.I.O.'s model-free path
    did. `executable`, `may_request_followup` and `contains_links` are
    Fabric's pinned `False`.
    """
    ident = row["incident_id"]
    modelled = route_used == "local"
    source = "local_model" if modelled else "deterministic_core"
    own = []
    for n, h in enumerate(projected["hypotheses"], 1):
        own.append({"schema_version": "mio-claim/v0.1", "claim_id": f"{ident}:hypothesis:{n}",
                    "statement": h["statement"], "source": source,
                    **({"model_ref": model, "model_generation": digest} if modelled else {}),
                    "limitations": ["unverified"] if modelled else []})
    for n, c in enumerate(projected["recommendations"], 1):
        own.append({"schema_version": "mio-claim/v0.1", "claim_id": f"{ident}:check:{n}",
                    "statement": c, "source": source,
                    **({"model_ref": model, "model_generation": digest} if modelled else {}),
                    "limitations": ["advice_only"]})
    limitations = ["advice_only", "edge_decides"]
    if fallback_reason:
        limitations.append(f"model_free:{fallback_reason}")
    return {
        "schema_version": "mio-advisory-result/v0.1",
        "result_id": f"{ident}:advice",
        "trace_id": _trace(ident),
        "request_ref": frame_id,
        "origin": "local",
        "model_ref": model if modelled else MODEL_FREE_REF,
        "model_generation": digest if modelled else None,
        "produced_at": produced_at,
        "claim_set": {"schema_version": "mio-claim-set/v0.1",
                      "claim_set_id": f"{ident}:advice:claims",
                      "trace_id": _trace(ident), "frozen_at": produced_at,
                      "claims": list(claims) + own},
        "narrative_text": _narrative(projected),
        "limitations": limitations,
    }


def advice_event(row: dict, *, generated_at: str, projected: dict, route_requested: str,
                 route_used: str, model: str | None, digest: str | None,
                 fallback_reason: str | None, knowledge_state: str,
                 frame: Any, advisory: Any) -> dict:
    """The advice ledger event. `frame` and `advisory` are admitted `Admission`s."""
    return {
        "event_type": ADVICE_EVENT,
        "schema": SCHEMA,
        "incident_id": row["incident_id"],
        "label": LABEL,
        "authority": AUTHORITY,
        "display_label": DISPLAY_LABEL_MODEL if route_used == "local" else DISPLAY_LABEL_NONE,
        "notice": EDGE_NOTICE,
        "route": {"requested": route_requested, "used": route_used, "model": model,
                  "model_digest": digest, "fallback_reason": fallback_reason},
        "edge_would": row["edge_would"],
        "policy_reason": row["policy_reason"],
        "knowledge_state": knowledge_state,
        "hypotheses": projected["hypotheses"],
        "evidence_gaps": projected["evidence_gaps"],
        "recommendations": projected["recommendations"],
        "fabric": {
            "situation_frame": {"schema_version": frame.schema_version, "digest": frame.digest},
            "advisory_result": {"schema_version": advisory.schema_version,
                                "digest": advisory.digest, "record": advisory.record},
        },
        "generated_at": generated_at,
    }


_EVENT_KEYS = {"event_type", "schema", "incident_id", "label", "authority", "display_label",
               "notice", "route", "edge_would", "policy_reason", "knowledge_state",
               "hypotheses", "evidence_gaps", "recommendations", "fabric", "generated_at"}


def _strings(value: Any, cap: int, limit: int) -> bool:
    return (type(value) is list and len(value) <= cap
            and all(type(v) is str and 0 < len(v) <= limit for v in value))


def read_advice_event(event: Any) -> dict:
    """Strictly read one advice event; raise `AdviceRefused` on anything else.

    Refuses an event that claims any authority or another label, a route or
    fallback reason outside the closed words, a model route without a pinned
    name and digest, and a model-free route that names a model.
    """
    try:
        if type(event) is not dict or set(event) != _EVENT_KEYS:
            raise ValueError
        if (event["event_type"] != ADVICE_EVENT or event["schema"] != SCHEMA
                or event["label"] != LABEL or event["authority"] != AUTHORITY
                or event["notice"] != EDGE_NOTICE):
            raise ValueError
        if type(event["incident_id"]) is not str or not _INCIDENT.fullmatch(event["incident_id"]):
            raise ValueError
        route = event["route"]
        if type(route) is not dict or set(route) != {"requested", "used", "model", "model_digest",
                                                     "fallback_reason"}:
            raise ValueError
        if route["requested"] not in ROUTES or route["used"] not in ROUTES:
            raise ValueError
        if route["used"] == "local":
            if (type(route["model"]) is not str or not _MODEL.fullmatch(route["model"])
                    or type(route["model_digest"]) is not str
                    or not _DIGEST.fullmatch(route["model_digest"])
                    or route["fallback_reason"] is not None
                    or event["display_label"] != DISPLAY_LABEL_MODEL):
                raise ValueError
        elif (route["model"] is not None or route["model_digest"] is not None
              or route["fallback_reason"] not in FALLBACK_REASONS
              or event["display_label"] != DISPLAY_LABEL_NONE):
            raise ValueError
        for key in ("edge_would", "policy_reason", "knowledge_state", "generated_at"):
            if type(event[key]) is not str or not 0 < len(event[key]) <= 64:
                raise ValueError
        if not (_strings(event["evidence_gaps"], 12, 160)
                and _strings(event["recommendations"], 6, MAX_ITEM_CHARS)):
            raise ValueError
        hyps = event["hypotheses"]
        if type(hyps) is not list or len(hyps) > 4 or any(
                type(h) is not dict or set(h) != {"statement", "missing_evidence"}
                or type(h["statement"]) is not str or not 0 < len(h["statement"]) <= MAX_ITEM_CHARS
                or not _strings(h["missing_evidence"], MAX_ITEMS, 160) for h in hyps):
            raise ValueError
        fabric = event["fabric"]
        if type(fabric) is not dict or set(fabric) != {"situation_frame", "advisory_result"}:
            raise ValueError
        frame, result = fabric["situation_frame"], fabric["advisory_result"]
        if (type(frame) is not dict or set(frame) != {"schema_version", "digest"}
                or type(result) is not dict
                or set(result) != {"schema_version", "digest", "record"}
                or any(type(d) is not str or not _DIGEST.fullmatch(d)
                       for d in (frame["digest"], result["digest"]))):
            raise ValueError
        record = result["record"]
        if (type(record) is not dict or record.get("authority") != "advisory_only"
                or record.get("executable") is not False
                or record.get("may_request_followup") is not False
                or record.get("contains_links") is not False):
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise AdviceRefused("advice_event_refused") from None
    return event


# -- ADR-0022's value check ---------------------------------------------------

#: Port numbers as text writes them: "port 18080", "ポート 18080",
#: "18080番ポート", "18080/tcp", "tcp/18080", "192.0.2.1:18080", "[::1]:18080".
_PORT_FORMS = (
    re.compile(r"(?i)(?<![a-z])ports?\s*(?:number|no\.?)?\s*[:=#]?\s*(\d{1,6})(?!\d)"),
    re.compile(r"ポート(?:番号)?\s*[:=は]?\s*(\d{1,6})(?!\d)"),
    re.compile(r"(?<![\d.])(\d{1,6})\s*番?ポート"),
    re.compile(r"(?i)(?<![\d.])(\d{1,6})\s*/\s*(?:tcp|udp)(?![a-z])"),
    re.compile(r"(?i)(?<![a-z])(?:tcp|udp)\s*/\s*(\d{1,6})(?!\d)"),
    re.compile(r"(?<![0-9A-Za-z.])(?:\d{1,3}\.){3}\d{1,3}:(\d{1,6})(?!\d)"),
    re.compile(r"\]:(\d{1,6})(?!\d)"),
)
#: At most this many values are listed per advice.
MAX_UNVERIFIED = 16
VALUE_KINDS = ("port", "address")
UNVERIFIED_REASON = "not_in_advice_input"


def values_in(text: str) -> list:
    """`(kind, value)` for every IP address and port number written in `text`,
    canonical, in order of first appearance (ADR-0022, value check)."""
    from .handoff import _IPV4, _IPV6

    text = unicodedata.normalize("NFKC", text if isinstance(text, str) else "")
    found = []
    for pattern in (_IPV4, _IPV6):
        for match in pattern.finditer(text):
            try:
                value = str(ipaddress.ip_address(match.group(0).split("%", 1)[0]))
            except ValueError:
                continue
            found.append((match.start(), "address", value))
    for pattern in _PORT_FORMS:
        found += [(m.start(1), "port", str(int(m.group(1)))) for m in pattern.finditer(text)]
    out = []
    for _, kind, value in sorted(found):
        if (kind, value) not in out:
            out.append((kind, value))
    return out


def _advice_texts(event: dict) -> list:
    return ([h["statement"] for h in event["hypotheses"]] + list(event["evidence_gaps"])
            + list(event["recommendations"]))


def _input_texts(event: dict) -> list:
    """What M.I.O. was given: Edge's claim and the Knowledge Lite claims."""
    claims = event["fabric"]["advisory_result"]["record"].get("claim_set", {}).get("claims", [])
    return [c.get("statement", "") for c in claims if isinstance(c, dict)
            and c.get("source") in ("deterministic_core", "knowledge_advisory")
            and isinstance(c.get("claim_id"), str)
            and (c["claim_id"].endswith(":edge") or ":knowledge:" in c["claim_id"])]


def unverified_values(event: dict) -> list:
    """Flags, never fixes: each port or address in the advice's text that its
    input (Edge's claim and the Knowledge Lite rows) does not carry.

    The explainer's row carries no address and no port, so for a real
    incident every port or address the advice writes is listed. The advice
    text itself is unchanged.
    """
    allowed = {pair for text in _input_texts(event) for pair in values_in(text)}
    seen = []
    for text in _advice_texts(event):
        for pair in values_in(text):
            if pair not in allowed and pair not in seen:
                seen.append(pair)
    return [{"kind": kind, "value": value, "reason": UNVERIFIED_REASON}
            for kind, value in seen[:MAX_UNVERIFIED]]


def knowledge_techniques(event: dict) -> list:
    """The Knowledge Lite techniques M.I.O. was given, from the admitted claims."""
    from .lite_import import TECHNIQUE_ID

    prefix = event["incident_id"] + ":knowledge:"
    claims = event["fabric"]["advisory_result"]["record"].get("claim_set", {}).get("claims", [])
    out = []
    for claim in claims:
        ident = claim.get("claim_id") if isinstance(claim, dict) else None
        if (isinstance(ident, str) and ident.startswith(prefix)
                and claim.get("source") == "knowledge_advisory"):
            technique = ident[len(prefix):]
            if TECHNIQUE_ID.fullmatch(technique) and technique not in out:
                out.append(technique)
    return out[:MAX_ITEMS]


# -- the status snapshot (ADR-0030 D9) ------------------------------------------

#: The newest advice records the snapshot keeps, newest first.
STATUS_LATEST = 8
#: The snapshot is rewritten every poll (15 s); older than this is stale.
STATUS_STALE_S = 120
#: Each entry is bounded by `read_advice_event`'s limits; eight of them,
#: written with `ensure_ascii` (6 bytes per non-ASCII character), fit.
STATUS_BYTES = 384 * 1024
#: The kind of answer, apart from its display label.
KINDS = {"local": "model", "none": "deterministic"}
STATUS_ENTRY_KEYS = (
    "incident_id", "kind", "display_label", "route_requested", "route_used", "model",
    "model_digest", "fallback_reason", "edge_would", "knowledge_state",
    "knowledge_techniques", "hypotheses", "evidence_gaps", "recommendations",
    "unverified_values", "generated_at")
_STATUS_KEYS = ("schema", "written_at", "label", "authority", "notice", "model_pins",
                "fabric", "retention", "advice")
PINS_STATES = ("absent", "refused", "loaded")
#: `not_checked` until the unit has offered its first record to the loop.
FABRIC_STATES = ("available", "unavailable", "not_checked")
#: The ledger's bounds and head, under `retention` (not `ledger`, a key the
#: UI's copies never carry, `tests/unit/test_ui_read_leaves.py`).
LEDGER_KEYS = ("retention_days", "retention_bytes", "head_sequence", "segments")


def status_entry(event: dict) -> dict:
    """One read advice event as `status` and the console show it."""
    route = event["route"]
    return {
        "incident_id": event["incident_id"],
        "kind": KINDS[route["used"]],
        "display_label": event["display_label"],
        "route_requested": route["requested"],
        "route_used": route["used"],
        "model": route["model"],
        "model_digest": route["model_digest"],
        "fallback_reason": route["fallback_reason"],
        "edge_would": event["edge_would"],
        "knowledge_state": event["knowledge_state"],
        "knowledge_techniques": knowledge_techniques(event),
        # The hypotheses' missing evidence is already in `evidence_gaps`.
        "hypotheses": [h["statement"] for h in event["hypotheses"]],
        "evidence_gaps": list(event["evidence_gaps"]),
        "recommendations": list(event["recommendations"]),
        "unverified_values": unverified_values(event),
        "generated_at": event["generated_at"],
    }


def status_snapshot(events: list, *, written_at: float, pins: str, fabric: str,
                    ledger: dict) -> dict:
    """What `status` and the console show (ADR-0030 D9): the latest advice.

    `events` are read advice events, oldest first; the newest eight are kept,
    newest first, one per incident. `pins` is one of `PINS_STATES`, `fabric`
    one of `FABRIC_STATES`; `ledger` names the retention bounds and the
    chain's head sequence (`LEDGER_KEYS`). `written_at` is epoch seconds, as
    the other operator snapshots.
    """
    latest, seen = [], set()
    for event in reversed(events):
        if event["incident_id"] in seen:
            continue
        seen.add(event["incident_id"])
        latest.append(status_entry(event))
        if len(latest) == STATUS_LATEST:
            break
    return {"schema": STATUS_SCHEMA, "written_at": float(written_at), "label": LABEL,
            "authority": AUTHORITY, "notice": EDGE_NOTICE, "model_pins": pins,
            "fabric": fabric, "retention": {key: ledger[key] for key in LEDGER_KEYS},
            "advice": latest}


def _text_ok(value, limit: int) -> bool:
    return type(value) is str and 0 < len(value) <= limit and clean(value, limit) == value


def _texts_ok(value, cap: int, limit: int) -> bool:
    return type(value) is list and len(value) <= cap and all(_text_ok(v, limit) for v in value)


def _check_entry(entry) -> None:
    from .lite_import import TECHNIQUE_ID

    if type(entry) is not dict or set(entry) != set(STATUS_ENTRY_KEYS):
        raise ValueError("entry")
    if type(entry["incident_id"]) is not str or not _INCIDENT.fullmatch(entry["incident_id"]):
        raise ValueError("incident_id")
    used = entry["route_used"]
    if used not in ROUTES or entry["route_requested"] not in ROUTES or entry["kind"] != KINDS[used]:
        raise ValueError("route")
    if used == "local":
        if (type(entry["model"]) is not str or not _MODEL.fullmatch(entry["model"])
                or type(entry["model_digest"]) is not str
                or not _DIGEST.fullmatch(entry["model_digest"])
                or entry["fallback_reason"] is not None
                or entry["display_label"] != DISPLAY_LABEL_MODEL):
            raise ValueError("model route")
    elif (entry["model"] is not None or entry["model_digest"] is not None
          or entry["fallback_reason"] not in FALLBACK_REASONS
          or entry["display_label"] != DISPLAY_LABEL_NONE):
        raise ValueError("model-free route")
    for key in ("edge_would", "knowledge_state", "generated_at"):
        if type(entry[key]) is not str or not re.fullmatch(r"[A-Za-z0-9_:.+-]{1,64}", entry[key]):
            raise ValueError(key)
    techniques = entry["knowledge_techniques"]
    if (type(techniques) is not list or len(techniques) > MAX_ITEMS
            or any(type(t) is not str or not TECHNIQUE_ID.fullmatch(t) for t in techniques)):
        raise ValueError("techniques")
    if not (_texts_ok(entry["hypotheses"], 4, MAX_ITEM_CHARS)
            and _texts_ok(entry["evidence_gaps"], 12, 160)
            and _texts_ok(entry["recommendations"], 6, MAX_ITEM_CHARS)):
        raise ValueError("texts")
    flags = entry["unverified_values"]
    if type(flags) is not list or len(flags) > MAX_UNVERIFIED:
        raise ValueError("unverified")
    for flag in flags:
        if (type(flag) is not dict or set(flag) != {"kind", "value", "reason"}
                or flag["kind"] not in VALUE_KINDS or flag["reason"] != UNVERIFIED_REASON
                or type(flag["value"]) is not str or values_in(
                    flag["value"] if flag["kind"] == "address" else f"port {flag['value']}")
                != [(flag["kind"], flag["value"])]):
            raise ValueError("unverified")


def read_status_snapshot(raw) -> dict | None:
    """Strictly read the advice unit's status snapshot; `None` outside its shape.

    Refuses another schema (v1 included), an oversized body, any key this
    build does not write, any authority other than `none`, any label other
    than `advice-only`, a route or fallback reason outside the closed words,
    text with control characters or over its bound, and a listed value that
    is not a port or an address.
    """
    try:
        if type(raw) is not bytes or len(raw) > STATUS_BYTES:
            raise ValueError("size")
        value = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
        if type(value) is not dict or set(value) != set(_STATUS_KEYS):
            raise ValueError("keys")
        if (value["schema"] != STATUS_SCHEMA or value["label"] != LABEL
                or value["authority"] != AUTHORITY or value["notice"] != EDGE_NOTICE
                or value["model_pins"] not in PINS_STATES or value["fabric"] not in FABRIC_STATES):
            raise ValueError("words")
        written = value["written_at"]
        if type(written) not in (int, float) or not math.isfinite(written) or written < 0:
            raise ValueError("written_at")
        ledger = value["retention"]
        if (type(ledger) is not dict or set(ledger) != set(LEDGER_KEYS)
                or any(type(ledger[k]) is not int or not 0 <= ledger[k] < 2**53 for k in LEDGER_KEYS)):
            raise ValueError("ledger")
        advice = value["advice"]
        if type(advice) is not list or len(advice) > STATUS_LATEST:
            raise ValueError("advice")
        for entry in advice:
            _check_entry(entry)
        if len({entry["incident_id"] for entry in advice}) != len(advice):
            raise ValueError("duplicate incident")
    except (ValueError, TypeError, KeyError, UnicodeDecodeError, RecursionError):
        return None
    return value


def _no_constant(name):
    raise ValueError(name)
