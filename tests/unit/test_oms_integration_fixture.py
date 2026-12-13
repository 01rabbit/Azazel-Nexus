import os
import socket

import pytest

from tools.oms_integration_fixture import advisory_view, consume_batch, project


def record() -> dict:
    return dict(evidence_id="sample", source="sample", trace_id="synthetic", observed_at="2026-01-01T00:00:00Z",
                content_digest="a"*64, availability="expired", execution_state="would", coverage="partial",
                payload="private")


def test_project_and_acknowledge() -> None:
    item = project(record())
    assert (item.availability, item.execution_state, item.coverage) == ("expired", "would", "partial")
    assert not hasattr(item, "payload")
    cursor = []
    assert consume_batch([(1, record())], 0, lambda e: False, cursor.append) == 0
    assert cursor == []
    assert consume_batch([(1, record()), (3, record())], 0, lambda e: True, cursor.append) == 1
    assert cursor == [1]


def test_offline_read_admission() -> None:
    reader, other = socket.socketpair()
    with reader, other:
        options = dict(scopes={os.getuid(): "mission-a"}, admitted=True, core_reserve_ok=True,
                       audit_ready=True, lookup=lambda scope, term: [])
        request = {"op": "memory.search", "term": "test"}
        assert advisory_view(reader, request, **options) == {"advisory_only": True, "results": []}
        valid = dict(scope="mission-a", memory_id="00000000-0000-4000-8000-000000000000",
                     revision=1, digest="a"*64, limitations=["scope-limited"], counterevidence=[])
        def lookup(row):
            return options | {"lookup": lambda s, t: [row]}
        assert advisory_view(reader, request, **lookup(valid))["results"][0]["revision"] == 1
        for invalid in ({"revision": True}, {"counterevidence": ["a"*64]*4}, {"limitations": ["injected"]}):
            with pytest.raises(ValueError, match="untrusted"):
                advisory_view(reader, request, **lookup(valid | invalid))
        for setting, error in [({"scopes": {}}, "UNAUTHORIZED"), ({"core_reserve_ok": False}, "RESOURCE_LIMIT"),
                               ({"admitted": False}, "OMS_DISABLED"), ({"audit_ready": False}, "AUDIT_UNAVAILABLE")]:
            assert advisory_view(reader, request, **(options | setting)) == {"error": error}
        assert advisory_view(reader, request | {"scope": "b"}, **options) == {"error": "INVALID_SCHEMA"}
        with pytest.raises(ValueError, match="untrusted"):
            advisory_view(reader, request, **(options | {"lookup": lambda s, t: [{"scope": "mission-b"}]}))


def test_matched_evaluation() -> None:
    from tools.oms_pilot_evaluation import summarize
    rows = [dict(block="synthetic", arm=arm, investigation_s="10" if arm == "A" else "5",
                 edge_p95_ms="4", quality="3") for arm in "ABCD"]
    assert summarize(rows)["median_paired_effects"]["C"]["time_reduction_pct"] == 50
    for malformed in (rows[:-1], rows + rows[:1], [rows[0] | {"quality": "nan"}, *rows[1:]]):
        with pytest.raises(ValueError):
            summarize(malformed)


def test_review_requires_durable_intent_and_revocation_survives_audit_failure() -> None:
    peer, other = socket.socketpair()
    calls = []
    def unavailable(event: str) -> None:
        raise OSError("synthetic audit unavailable")
    from tools.oms_integration_fixture import apply_review
    with peer, other:
        kwargs = dict(approvers=frozenset({os.getuid()}), admitted=True, reserve_ok=True,
                      audit=unavailable, apply=lambda: calls.append("committed"))
        assert apply_review(peer, action="review", **kwargs) == "AUDIT_UNAVAILABLE"
        assert calls == []
        assert apply_review(peer, action="revoke", **(kwargs | {"reserve_ok": False})) == "AUDIT_RECONCILIATION_REQUIRED"
        assert calls == ["committed"]


def test_registered_cohort_retains_failures_and_unstarted_blocks():
    from tools.oms_pilot_evaluation import summarize_registered
    roster = [dict(block=str(i), order=order) for i, order in enumerate(("ABCD", "BCDA", "CDAB", "DABC") * 3)]
    completed = [dict(block="0", arm=arm, investigation_s="10", edge_p95_ms="2", quality="4", status="completed")
                 for arm in "ABCD"]
    failed = dict(block="1", arm="B", status="failed")
    report = summarize_registered([*completed, failed], roster)
    assert report["registered_blocks"] == 12
    assert report["complete_case_summary"]["blocks"] == 1
    assert report["incomplete_blocks"]["1"] == {"failed": ["B"], "missing": list("CDA")}
    assert report["incomplete_blocks"]["2"]["missing"] == list("CDAB")
    assert summarize_registered([], roster)["complete_case_summary"] is None
    for rows, allocation in (([failed, failed], roster), ([failed | {"block":"99"}], roster), ([], roster[:-1])):
        with pytest.raises(ValueError):
            summarize_registered(rows, allocation)


def test_case_allocation_is_reproducible_and_enforced():
    from tools.oms_pilot_evaluation import allocate_cases, summarize_registered
    roster = [dict(block=str(i), order=o) for i, o in enumerate(("ABCD", "BCDA", "CDAB", "DABC") * 3)]
    cases = [dict(block=r["block"], case_id=r["block"] + arm) for r in roster for arm in "ABCD"]
    allocated = allocate_cases(cases, roster, 598)
    assert allocated == allocate_cases(cases[::-1], roster[::-1], 598)
    assert allocated != allocate_cases(cases, roster, 599)
    first = allocated[0]
    obs = dict(block=first["block"], arm="A", case_id=first["case_A"], status="failed")
    assert summarize_registered([obs], allocated)["registered_blocks"] == 12
    with pytest.raises(ValueError, match="registered case"):
        summarize_registered([obs | {"case_id":first["case_B"]}], allocated)
    for bad in (cases[:-1], cases + cases[:1]):
        with pytest.raises(ValueError):
            allocate_cases(bad, roster, 598)


def test_arm_table_reports_answer_composition_full_scores_and_gaps():
    from tools.oms_pilot_evaluation import allocate_cases, summarize_registered
    roster = [dict(block=str(i), order=o) for i, o in enumerate(("ABCD", "BCDA", "CDAB", "DABC") * 3)]
    cases = [dict(block=r["block"], case_id=r["block"] + arm) for r in roster for arm in "ABCD"]
    allocated = allocate_cases(cases, roster, 598)
    key = [dict(case_id=c["case_id"], 判断="可" if c["case_id"].endswith(("A", "B")) else "不可") for c in cases]
    first, second = allocated[0], allocated[1]
    rows = [dict(block=first["block"], arm=arm, case_id=first["case_" + arm], investigation_s="10",
                 edge_p95_ms="2", quality="4" if arm != "D" else "3", status="completed") for arm in "ABCD"]
    rows.append(dict(block=second["block"], arm="B", case_id=second["case_B"], status="failed"))
    table = summarize_registered(rows, allocated, key)["arm_table"]
    assert table["A"]["registered"] == 12
    assert table["A"]["scored"] == 1 and table["A"]["full_score"] == 1 and table["A"]["full_score_pct"] == 100.0
    assert table["D"]["full_score"] == 0 and table["D"]["full_score_rate"] == 0
    assert table["B"]["failed"] == 1 and table["B"]["not_started"] == 10
    assert table["C"]["not_started"] == 11
    assert sum(table[arm]["key_yes"] + table[arm]["key_no"] for arm in "ABCD") == 48
    assert all(table[arm]["key_yes"] + table[arm]["key_no"] == 12 for arm in "ABCD")
    empty = summarize_registered([], allocated)["arm_table"]
    assert empty["A"]["full_score_rate"] is None and empty["A"]["full_score_pct"] is None and "key_yes" not in empty["A"]
    for bad_key in (key[:-1], key + key[:1], [key[0] | {"判断": "maybe"}, *key[1:]]):
        with pytest.raises(ValueError, match="answer key"):
            summarize_registered(rows, allocated, bad_key)
    with pytest.raises(ValueError, match="case-assigned roster"):
        summarize_registered([], roster, key)
