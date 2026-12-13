"""Summarize matched post-First-Light evaluation records; never activates OMS."""

import argparse
import csv
import json
import math
import random
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

ARMS = ("A", "B", "C", "D")


def _measure(row: dict[str, str]) -> tuple[float, float, float]:
    duration, latency, score = (float(row[k]) for k in ("investigation_s", "edge_p95_ms", "quality"))
    if not all(math.isfinite(v) for v in (duration, latency, score)) or min(duration, latency) <= 0 or not 0 <= score <= 4:
        raise ValueError("invalid measurement")
    return duration, latency, score


def summarize(rows: list[dict[str, str]]) -> dict:
    """Each block contains one held-out matched observation for each arm."""
    blocks = defaultdict(dict)
    for row in rows:
        block, arm = row["block"], row["arm"]
        if not block or arm not in ARMS or arm in blocks[block]:
            raise ValueError("invalid or duplicate observation")
        blocks[block][arm] = _measure(row)
    if not blocks or any(set(block) != set(ARMS) for block in blocks.values()):
        raise ValueError("incomplete matched blocks")
    result = {}
    for arm in ARMS:
        times, latencies, qualities = [], [], []
        for block in blocks.values():
            baseline, obs = block["A"], block[arm]
            times.append(100 * (1 - obs[0] / baseline[0]))
            latencies.append(100 * (obs[1] / baseline[1] - 1))
            qualities.append(obs[2] - baseline[2])
        result[arm] = {"time_reduction_pct": median(times), "edge_latency_increase_pct": median(latencies),
                       "quality_delta": median(qualities), "time_reduction_range_pct": [min(times), max(times)]}
    return {"blocks": len(blocks), "median_paired_effects": result}


def _orders(roster: list[dict[str, str]]) -> dict[str, str]:
    orders = ("ABCD", "BCDA", "CDAB", "DABC")
    assignments = {}
    for row in roster:
        block, order = row["block"], row["order"]
        if not block or block in assignments or order not in orders:
            raise ValueError("invalid allocation")
        assignments[block] = order
    counts = [list(assignments.values()).count(order) for order in orders]
    if min(counts) < 3 or len(set(counts)) != 1:
        raise ValueError("expected at least 12 equally allocated blocks")
    return assignments


CASE_FIELDS = tuple("case_" + arm for arm in ARMS)


def allocate_cases(cases: list[dict[str, str]], roster: list[dict[str, str]], seed: int) -> list[dict]:
    orders = _orders(roster)
    pools = {block: [] for block in orders}
    seen = set()
    for row in cases:
        block, case = row["block"], row["case_id"]
        if block not in pools or not case or not case.strip() or case in seen:
            raise ValueError("unexpected block or invalid/duplicate case")
        pools[block].append(case)
        seen.add(case)
    rng = random.Random(seed)
    allocated = []
    for block in sorted(orders):
        pool = sorted(pools[block])
        if len(pool) != len(ARMS):
            raise ValueError("expected four distinct held-out cases per block")
        rng.shuffle(pool)
        allocated.append({"block": block, "order": orders[block], **dict(zip(CASE_FIELDS, pool))})
    return allocated


KEY_VERDICTS = {"可": "yes", "不可": "no"}


def _key_verdicts(key: list[dict[str, str]], expected: dict) -> dict[str, str]:
    """The private answer key, read only for counts: case_id -> yes/no."""
    if not expected:
        raise ValueError("an answer key needs a case-assigned roster")
    verdicts = {}
    for row in key:
        case, verdict = (row.get("case_id") or "").strip(), (row.get("判断") or "").strip()
        if not case or case in verdicts or verdict not in KEY_VERDICTS:
            raise ValueError("invalid or duplicate answer key row")
        verdicts[case] = KEY_VERDICTS[verdict]
    if any(case not in verdicts for case in expected.values()):
        raise ValueError("answer key does not cover every registered case")
    return verdicts


def _arm_table(assignments: dict, observed: dict, expected: dict, verdicts: dict | None) -> dict:
    """One row per arm over the registered denominator (#598, 2026-12-13).

    Answer composition counts every registered case of the arm; the full
    score rate is observations scoring 4 over scored (completed)
    observations, and is null when none was scored."""
    table = {}
    for arm in ARMS:
        records = [observed[block].get(arm) for block in assignments]
        scored = [r for r in records if r is not None and r["status"] == "completed"]
        measures = [_measure(r) for r in scored]
        scores = [m[2] for m in measures]
        full = scores.count(4)
        rate = full / len(scored) if scored else None
        row = {"registered": len(assignments), "scored": len(scored), "full_score": full,
               "full_score_rate": rate, "full_score_pct": None if rate is None else round(100 * rate, 1),
               "failed": sum(1 for r in records if r is not None and r["status"] == "failed"),
               "not_started": sum(1 for r in records if r is None)}
        row["median_investigation_s"] = median(m[0] for m in measures) if scored else None
        row["median_quality"] = median(scores) if scored else None
        if verdicts is not None:
            answers = [verdicts[expected[block, arm]] for block in assignments]
            row["key_yes"], row["key_no"] = answers.count("yes"), answers.count("no")
        table[arm] = row
    return table


def summarize_registered(rows: list[dict[str, str]], roster: list[dict[str, str]],
                         answer_key: list[dict[str, str]] | None = None) -> dict:
    """Retain the pre-registered denominator, including blocks with zero observations."""
    assignments = _orders(roster)
    expected = {}
    if any(key in row for row in roster for key in CASE_FIELDS):
        seen = set()
        for row in roster:
            for arm, key in zip(ARMS, CASE_FIELDS):
                case = row.get(key)
                if not case or not case.strip() or case in seen:
                    raise ValueError("missing or duplicate registered case")
                seen.add(case)
                expected[row["block"], arm] = case
    observed = {block: {} for block in assignments}
    for row in rows:
        block, arm = row["block"], row["arm"]
        if block not in assignments or arm not in ARMS or arm in observed[block]:
            raise ValueError("unexpected or duplicate observation")
        if expected and row.get("case_id") != expected[block, arm]:
            raise ValueError("observation differs from registered case")
        status = row["status"]
        if status not in ("completed", "failed"):
            raise ValueError("invalid observation status")
        if status == "completed":
            _measure(row)
        observed[block][arm] = row
    verdicts = _key_verdicts(answer_key, expected) if answer_key is not None else None
    complete = []
    incomplete = {}
    for block, order in assignments.items():
        records = observed[block]
        missing = [arm for arm in order if arm not in records]
        failed = [arm for arm in order if arm in records and records[arm]["status"] == "failed"]
        if missing or failed:
            incomplete[block] = {"missing": missing, "failed": failed}
        else:
            complete.extend(records.values())
    report = {"registered_blocks": len(assignments), "incomplete_blocks": incomplete,
            "arm_table": _arm_table(assignments, observed, expected, verdicts),
            "complete_case_summary": summarize(complete) if complete else None}
    if answer_key and any("訂正取消件数" in row for row in answer_key):
        report["correction_table"] = _correction_table(answer_key, expected, observed)
    return report


def _correction_table(key, expected, observed):
    group_by_case = {}
    for row in key:
        count = (row.get("訂正取消件数") or "").strip()
        if not count.isascii() or not count.isdecimal():
            raise ValueError("訂正取消件数 must be a nonnegative integer for every case")
        group_by_case[row["case_id"].strip()] = "present" if int(count) else "absent"

    groups = {"absent": [], "present": []}
    for (block, arm), case in expected.items():
        groups[group_by_case[case]].append(observed[block].get(arm))

    table = {}
    for group, records in groups.items():
        measures = [_measure(row) for row in records if row and row["status"] == "completed"]
        table[group] = {
            "registered": len(records),
            "scored": len(measures),
            "median_investigation_s": median(m[0] for m in measures) if measures else None,
            "median_quality": median(m[2] for m in measures) if measures else None,
        }
    return table


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    parser.add_argument("--roster", type=Path, help="pre-registered block,order CSV")
    parser.add_argument("--key", type=Path,
                        help="private answer key CSV (case_id,判断 with 可/不可); adds arm verdict counts and, with 訂正取消件数, correction groups")
    parser.add_argument("--allocate-cases", type=int, metavar="SEED",
                        help="read block,case_id CSV as positional input and emit a case-assigned roster")
    args = parser.parse_args()
    if args.allocate_cases is not None and not args.roster:
        parser.error("--allocate-cases requires --roster")
    if args.key and not args.roster:
        parser.error("--key requires --roster")
    with args.observations.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if args.roster:
        with args.roster.open(encoding="utf-8", newline="") as stream:
            roster = list(csv.DictReader(stream))
        if args.allocate_cases is not None:
            allocated = allocate_cases(rows, roster, args.allocate_cases)
            writer = csv.DictWriter(sys.stdout, fieldnames=["block", "order", *CASE_FIELDS])
            writer.writeheader()
            writer.writerows(allocated)
            sys.exit(0)
        key = None
        if args.key:
            with args.key.open(encoding="utf-8", newline="") as stream:
                key = list(csv.DictReader(stream))
        report = summarize_registered(rows, roster, key)
    else:
        report = summarize(rows)
    print(json.dumps(report, indent=2))
