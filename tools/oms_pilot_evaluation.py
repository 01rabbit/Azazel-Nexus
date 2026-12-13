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


def summarize_registered(rows: list[dict[str, str]], roster: list[dict[str, str]]) -> dict:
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
    return {"registered_blocks": len(assignments), "incomplete_blocks": incomplete,
            "complete_case_summary": summarize(complete) if complete else None}


def summarize_v2(rows: list[dict[str, str]], roster: list[dict[str, str]], key: list[dict[str, str]]) -> dict:
    """Publish arm-level aggregates only; the frozen review key stays local."""
    registered = summarize_registered(rows, roster)
    if len(roster) != 12 or not all(all(field in row for field in CASE_FIELDS) for row in roster):
        raise ValueError("v2 requires the 12-block case-assigned roster")
    answers = {}
    for row in key:
        identity = (row.get("block"), row.get("case_id"))
        answer = row.get("判断")
        if identity in answers or answer not in ("可", "不可"):
            raise ValueError("invalid or duplicate review key entry")
        answers[identity] = answer
    if set(answers) != {(r["block"], r[field]) for r in roster for field in CASE_FIELDS}:
        raise ValueError("review key differs from registered cases")

    paired = registered["complete_case_summary"]
    arms = {}
    for arm in ARMS:
        records = [r for r in rows if r["arm"] == arm]
        measures = [_measure(r) for r in records if r["status"] == "completed"]
        scores = [score for _, _, score in measures]
        if any(not score.is_integer() for score in scores):
            raise ValueError("v2 quality must be an integer from zero to four")
        yes = sum(answers[r["block"], r["case_" + arm]] == "可" for r in roster)
        full = scores.count(4)
        effects = paired["median_paired_effects"][arm] if paired else None
        arms[arm] = {
            "registered": len(roster), "scored": len(scores), "failed": len(records) - len(scores),
            "missing": len(roster) - len(records), "expected_answers": {"可": yes, "不可": len(roster) - yes},
            "median_investigation_s": median(m[0] for m in measures) if measures else None,
            "median_quality": median(scores) if scores else None,
            "full_score_count": full, "full_score_pct": 100 * full / len(scores) if scores else None,
            "median_paired_vs_A": effects,
        }
    return {"registered_blocks": len(roster), "complete_blocks": paired["blocks"] if paired else 0, "arms": arms}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    parser.add_argument("--roster", type=Path, help="pre-registered block,order CSV")
    parser.add_argument("--allocate-cases", type=int, metavar="SEED",
                        help="read block,case_id CSV as positional input and emit a case-assigned roster")
    parser.add_argument("--review-key", type=Path, help="private v2 review-key.csv for the aggregate arm report")
    args = parser.parse_args()
    if args.review_key and (not args.roster or args.allocate_cases is not None):
        parser.error("--review-key requires a case-assigned --roster and observations")
    if args.allocate_cases is not None and not args.roster:
        parser.error("--allocate-cases requires --roster")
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
        if args.review_key:
            with args.review_key.open(encoding="utf-8-sig", newline="") as stream:
                report = summarize_v2(rows, roster, list(csv.DictReader(stream)))
        else:
            report = summarize_registered(rows, roster)
    else:
        report = summarize(rows)
    print(json.dumps(report, indent=2))
