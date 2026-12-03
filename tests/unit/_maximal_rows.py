"""A recent row with every optional field at the reader's upper bound (window tests).

Moved out of the full-node trace tests when the trace was removed (ADR-0013).
"""
from azazel_nexus.incident_explain import build_recent_incident
from azazel_nexus.local_advisory import HANDOFF_NOTICE
from test_incident_explain import _core_full_node_fast, _record, _t1110


def _row():
    t = _t1110()
    record = _record({"route": "unavailable", "outcome": "unavailable", "reason": "mio_unavailable",
                      "text": None, "fast_assistance": _core_full_node_fast("not_queried")})
    record["technique_ids"] = ["T1110"]
    record["incident_id"] = t["incident_id"]
    return build_recent_incident(t, record=record)


def _maximal_guidance(incident_id):
    t = lambda k: ("Inspect the launch of the interpreter and check its parent " * 6)[:k].strip()
    return {"guidance_schema_version": "1.0.0", "content_kind": "deterministic_guidance",
            "generation_method": "deterministic_guidance", "model_calls": 0,
            "playbook_id": "p" * 60, "playbook_version": "v" * 90, "playbook_digest": "sha256:" + "a" * 64,
            "guidance_digest": "sha256:" + "b" * 64, "selection_mode": "s" * 90,
            "facts": [{"kind": "knowledge", "trust": "x" * 60, "text": t(280)}] * 8,
            "competing_explanations": [{"slot": "s" * 60, "role": "hostile", "prompt": t(280),
                                        "support": "unverified_candidate"}] * 4,
            "discriminating_material": [t(280)] * 8, "claim_boundaries": [t(280)] * 8,
            "unknown_groups": [{"text": t(280), "topic": "t" * 60, "sources": ["report"],
                                "merged": [t(280)] * 8}] * 8,
            "topics_addressed": [{"id": "i" * 60, "as_reported": t(280), "negative": False}] * 4,
            "weight_notes": [{"explanation": "e" * 60, "direction": "verification_priority_up",
                              "topic": "t" * 60, "as_reported": t(280)}] * 4,
            "next_checks": [{"id": "check-a", "tier": "required", "mode": "read_only_existing_authority", "text": t(240)},
                            {"id": "check-b", "tier": "required", "mode": "read_only_existing_authority", "text": t(240)},
                            {"id": "check-c", "tier": "optional_when_needed", "mode": "read_only_existing_authority", "text": t(240)},
                            {"id": "check-d", "tier": "optional_when_needed", "mode": "read_only_existing_authority", "text": t(240)}],
            "recommendation": {"recommended_action": "OBSERVE", "executable": False, "current_action": None,
                               "source": "deterministic_fixed"},
            "evidence_gaps": {"items": [{"marker": t(240), "question": t(240), "capability": t(240)}] * 4,
                              "reason": "r" * 90, "source": "deterministic"},
            "handoff": {"incident_id": incident_id, "privacy_class": "P3-restricted"}}


def _maximal_row(n):
    """A row with every optional field the reader accepts at its upper bound."""
    r = _row()
    r["incident_id"] = f"inc-{n:016x}"
    r["last_seen"] = r["last_seen"] + n
    text = lambda k: ("Inspect the launch of the interpreter and check its parent " * 5)[:k].strip()
    e = r["explanation"]
    # This build's shown row is the deterministic notice; an older build's
    # local-route answer is retired by the reader (ADR-0016), so it can no
    # longer size a window. The variable-length text is the first claim
    # boundary of the guidance (see `set_text`).
    e.update(state="notice_shown", route="deterministic handoff", outcome="unavailable",
             content_kind="deterministic_notice", notice=HANDOFF_NOTICE["en"],
             summary="", knowledge_refs_omitted=8)
    ref = {"technique_id": "T1110", "name": "n" * 120, "claim_id": "T1110",
           "bundle_digest_short": "sha256:" + "a" * 12, "generation": 2**62, "freshness": "current",
           "as_of": "2026-11-06T00:00:00Z", "citation": "c" * 160, "citation_state": "shown"}
    e["knowledge_refs"] = [ref] * 8
    e["guidance"] = _maximal_guidance(r["incident_id"])
    set_text(r, text(279))
    f = e["fast_assistance"]
    f["unknowns"] = [text(240)] * 8
    f["next_checks"] = [text(240)] * 8
    f["knowledge"] = [{"technique_id": "T1110", "name": "n" * 120, "summary": "s" * 240,
                       "freshness": "current", "as_of": "2026-11-06T00:00:00Z", "citation": "c" * 160,
                       "revocation_status": "clear", "claim_status": "reported_unverified"}] * 8
    f["dependency_outcome"] = {"knowledge": "available", "deception": "absent"}
    # No slow analysis: the reader drops an older build's (ADR-0016), so a row
    # that carried one is no larger than this once read.
    return r


def get_text(row):
    """The row's variable-length text: the first claim boundary of its guidance."""
    return row["explanation"]["guidance"]["claim_boundaries"][0]


def set_text(row, value):
    boundaries = row["explanation"]["guidance"]["claim_boundaries"]
    row["explanation"]["guidance"]["claim_boundaries"] = [value] + boundaries[1:]
