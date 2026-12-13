import json

import pytest

from tools.oms_pilot_evaluation import ARMS, summarize_registered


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
    report = summarize_registered(rows, roster, key)
    assert report["complete_case_summary"]["blocks"] == 1
    arm = report["arm_table"]["B"]
    assert (arm["median_investigation_s"], arm["median_quality"]) == (10, 3.5)
    assert (arm["full_score"], arm["scored"], arm["full_score_pct"]) == (1, 2, 50)
    assert report["complete_case_summary"]["median_paired_effects"]["B"]["time_reduction_pct"] == 50
    assert report["complete_case_summary"]["median_paired_effects"]["B"]["quality_delta"] == -1
    assert (report["arm_table"]["D"]["failed"], report["arm_table"]["D"]["not_started"]) == (1, 10)
    for i, arm in enumerate(ARMS):
        assert (report["arm_table"][arm]["key_yes"], report["arm_table"][arm]["key_no"]) == (i, 12-i)
    assert "private-" not in json.dumps(report)


def test_v2_empty_and_invalid_inputs():
    roster, key = fixture()
    empty = summarize_registered([], roster, key)
    assert empty["complete_case_summary"] is None
    for arm in empty["arm_table"].values():
        assert arm["not_started"] == 12 and arm["full_score"] == arm["scored"] == 0
        assert all(arm[k] is None for k in ("median_quality", "median_investigation_s", "full_score_pct"))
    for invalid in (key[:-1], key + key[:1], [key[0] | {"判断": "?"}, *key[1:]]):
        with pytest.raises(ValueError):
            summarize_registered([], roster, invalid)


def test_v3_correction_groups_include_partial_blocks_without_changing_paired_results():
    roster, key = fixture()
    v3 = [row | {"訂正取消件数": str(i % 4)} for i, row in enumerate(key)]
    rows = [observation(0, arm, 10 * i, i) for i, arm in enumerate(ARMS, 1)]
    rows += [observation(1, "A", 50, 3), observation(1, "B", 0, 0) | {"status": "failed"}]
    report = summarize_registered(rows, roster, list(reversed(v3)))
    assert report.pop("correction_table") == {
        "absent": dict(registered=12, scored=2, median_investigation_s=30, median_quality=2),
        "present": dict(registered=36, scored=3, median_investigation_s=30, median_quality=3),
    }
    assert report == summarize_registered(rows, roster, key)


def test_v3_empty_groups_and_invalid_counts():
    roster, key = fixture()
    key = [row | {"訂正取消件数": "0"} for row in key]
    table = summarize_registered([], roster, key)["correction_table"]
    for group, registered in [("absent", 48), ("present", 0)]:
        assert table[group] == dict(registered=registered, scored=0,
                                    median_investigation_s=None, median_quality=None)
    for invalid in [{}, {"訂正取消件数": ""}, {"訂正取消件数": "-1"}, {"訂正取消件数": "0.5"}]:
        row = key[0].copy()
        del row["訂正取消件数"]
        with pytest.raises(ValueError, match="訂正取消件数"):
            summarize_registered([], roster, [row | invalid, *key[1:]])
