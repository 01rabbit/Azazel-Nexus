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
