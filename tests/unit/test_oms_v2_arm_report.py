import json

import pytest

from tools.oms_pilot_evaluation import ARMS, summarize_v2


def fixture():
    roster, key = [], []
    for i, order in enumerate(("ABCD", "BCDA", "CDAB", "DABC") * 3):
        block = f"block-{i}"
        row = {"block": block, "order": order}
        for arm in ARMS:
            case = f"private-{arm}-{i}"
            row["case_" + arm] = case
            key.append({"block": block, "case_id": case, "判断": "可" if i < ARMS.index(arm) else "不可"})
        roster.append(row)
    return roster, key


def observation(i, arm, duration, score):
    return dict(block=f"block-{i}", arm=arm, case_id=f"private-{arm}-{i}", status="completed",
                investigation_s=str(duration), edge_p95_ms="2", quality=str(score))


def test_v2_separates_registered_scored_and_matched_denominators():
    roster, key = fixture()
    rows = [observation(0, arm, 10 if arm == "A" else 5, 4 if arm == "A" else 3) for arm in ARMS]
    rows.extend([observation(1, "B", 15, 4), observation(1, "D", 0, 0) | {"status": "failed"}])
    report = summarize_v2(rows, roster, key)
    assert report["complete_blocks"] == 1
    arm = report["arms"]["B"]
    assert (arm["median_investigation_s"], arm["median_quality"]) == (10, 3.5)
    assert (arm["full_score_count"], arm["scored"], arm["full_score_pct"]) == (1, 2, 50)
    assert arm["median_paired_vs_A"]["time_reduction_pct"] == 50
    assert arm["median_paired_vs_A"]["quality_delta"] == -1
    assert (report["arms"]["D"]["failed"], report["arms"]["D"]["missing"]) == (1, 10)
    for i, arm in enumerate(ARMS):
        assert report["arms"][arm]["expected_answers"] == {"可": i, "不可": 12-i}
    assert "private-" not in json.dumps(report)


def test_v2_empty_and_invalid_inputs():
    roster, key = fixture()
    empty = summarize_v2([], roster, key)
    assert empty["complete_blocks"] == 0
    for arm in empty["arms"].values():
        assert arm["missing"] == 12 and arm["full_score_count"] == arm["scored"] == 0
        assert all(arm[k] is None for k in ("median_quality", "median_investigation_s", "full_score_pct", "median_paired_vs_A"))
    for invalid in (key[:-1], key + key[:1], [key[0] | {"判断": "?"}, *key[1:]]):
        with pytest.raises(ValueError):
            summarize_v2([], roster, invalid)
    with pytest.raises(ValueError):
        summarize_v2([observation(0, "A", 1, 3.5)], roster, key)
