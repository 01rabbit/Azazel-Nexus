"""The explainer's rollback conversions for checkpoints an older build wrote.

The full-node trace, its origin and the technique past reference were removed
(ADR-0013): this build writes none of them, and its reader accepts them
without showing them. A checkpoint an older build left can still carry them,
and the release before them (74a6189) refuses such a checkpoint, so the
conversion that strips them stays. Moved here from the removed trace tests.
"""
import json

import pytest

from azazel_nexus.incident_explain import build_recent_incident, build_recent_incidents
from test_incident_explain import _core_full_node_fast, _record, _t1110

#: What an older build wrote (its shape is no longer read, only carried).
OLD_TRACE = {"transition_query": "queried", "last_attempt": None, "last_receipt": None,
             "observed_sequence": 7}


def _row(*, old=False, n=0):
    t = _t1110()
    fast = _core_full_node_fast("not_queried")
    record = _record({"route": "unavailable", "outcome": "unavailable", "reason": "mio_unavailable",
                      "text": None, "fast_assistance": fast})
    record["technique_ids"] = ["T1110"]
    record["incident_id"] = t["incident_id"]
    row = build_recent_incident(t, record=record)
    row["incident_id"] = "inc-" + f"{n:x}" * 16 if n else row["incident_id"]
    row["last_seen"] += n
    if old:
        row["full_node_trace"] = dict(OLD_TRACE)
        row["explanation"]["fast_assistance"]["full_node_context"] = {
            "full_node_context_status": "not_queried", "outcome": "not_queried",
            "query_origin": "observation_rule_v1"}
    return row


def _checkpoint(tmp_path, rows):
    from azazel_nexus_runtime import incident_explaind as d
    recent = build_recent_incidents([{k: v for k, v in r.items()} for r in rows], 0)
    # The builder lays rows out as given; the older build's fields ride along.
    recent["incidents"] = sorted(rows, key=lambda r: r["incident_id"])
    value = {"cursor": {"segment": None, "offset": 0, "sequence": 0, "last_hash": "0" * 64,
                        "broken": False}, "pending": [], "recent": recent,
             "audit_severities": {}, "audit_forward_dropped": 0, "audit_forward_refused": 0,
             "explained_ids": {}, "explained": 0, "last_explained_at": None, "refused": {},
             "chain_broken": False, "mio_available": True, "knowledge_available": True}
    path = tmp_path / "cursor.json"
    path.write_bytes(d.canonical(value) + b"\n")
    return path, d


def test_an_older_checkpoint_is_decoded_and_its_full_node_fields_are_not_needed(tmp_path):
    path, d = _checkpoint(tmp_path, [_row(old=True), _row(n=1)])
    assert d.decode_checkpoint(path.read_bytes()) is not None


def test_rollback_conversion_strips_only_trace_and_origin(tmp_path):
    path, d = _checkpoint(tmp_path, [_row(old=True), _row(n=1)])
    original = path.read_bytes()
    assert d.checkpoint_for_release_before_full_node_trace(path) == 1
    out = path.read_text()
    assert "full_node_trace" not in out and "query_origin" not in out
    assert path.with_name("cursor.json.pre-rollback").read_bytes() == original
    with pytest.raises(ValueError, match="rollback_backup_exists"):
        d.checkpoint_for_release_before_full_node_trace(path)


def test_an_existing_backup_is_refused_even_when_identical(tmp_path):
    path, d = _checkpoint(tmp_path, [_row(old=True)])
    backup = path.with_name("cursor.json.pre-rollback")
    backup.write_bytes(path.read_bytes())
    original = path.read_bytes()
    with pytest.raises(ValueError, match="rollback_backup_exists"):
        d.checkpoint_for_release_before_full_node_trace(path)
    assert path.read_bytes() == original and backup.read_bytes() == original


def test_a_refused_checkpoint_is_not_rewritten_by_the_trace_conversion(tmp_path):
    from azazel_nexus_runtime import incident_explaind as d
    path = tmp_path / "cursor.json"
    path.write_bytes(b'{"cursor": "broken"}')
    with pytest.raises(ValueError):
        d.checkpoint_for_release_before_full_node_trace(path)
    assert not path.with_name("cursor.json.pre-rollback").exists()


def test_a_checkpoint_this_build_writes_carries_no_full_node_field(tmp_path):
    path, d = _checkpoint(tmp_path, [_row(n=1)])
    text = path.read_text()
    assert "full_node_trace" not in text and "technique_past_reference" not in text
    assert "full_node_context" not in json.loads(text)["recent"]["incidents"][0]["explanation"][
        "fast_assistance"]
