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
- the strict reader of that event and the status snapshot built from it.

Nothing here can reach Edge, intake, the explainer or any enforcement path:
the package imports no transport (`tests/unit/test_boundary_static.py`), and
the advice is a record a person reads. Model text is untrusted: bounded,
stripped of control characters, never executed and never parsed for commands.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

__all__ = [
    "ADVICE_EVENT",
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
    "STATUS_SCHEMA",
    "AdviceRefused",
    "advice_event",
    "advisory_result",
    "clean",
    "edge_claim",
    "knowledge_claim",
    "project_assistance",
    "read_advice_event",
    "situation_frame",
    "status_snapshot",
]

SCHEMA = "azazel-nexus/mio-advice/v1"
STATUS_SCHEMA = "azazel-nexus/mio-advice-status/v1"
ADVICE_EVENT = "mio.advice"
#: An incident the unit could not advise on (no Fabric, M.I.O. missing, the
#: frame refused); recorded so that "no advice" is never silent.
ADVICE_REFUSED_EVENT = "mio.advice.refused"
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


def status_snapshot(events: list, *, written_at: str, pins: str, fabric: str) -> dict:
    """What `status` and the console show (ADR-0030 D9): the latest advice.

    `events` are read advice events, oldest first; the newest eight are kept,
    newest first. `pins` is `absent`, `refused` or `loaded`; `fabric` is
    `available` or `unavailable`.
    """
    latest = []
    for event in reversed(events[-8:]):
        latest.append({
            "incident_id": event["incident_id"],
            "display_label": event["display_label"],
            "route_used": event["route"]["used"],
            "model": event["route"]["model"],
            "fallback_reason": event["route"]["fallback_reason"],
            "edge_would": event["edge_would"],
            "recommendations": event["recommendations"],
            "generated_at": event["generated_at"],
        })
    return {"schema": STATUS_SCHEMA, "label": LABEL, "authority": AUTHORITY,
            "notice": EDGE_NOTICE, "written_at": written_at, "model_pins": pins,
            "fabric": fabric, "latest": latest}
