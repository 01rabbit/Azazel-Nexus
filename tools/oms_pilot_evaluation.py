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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    parser.add_argument("--roster", type=Path, help="pre-registered block,order CSV")
    parser.add_argument("--allocate-cases", type=int, metavar="SEED",
                        help="read block,case_id CSV as positional input and emit a case-assigned roster")
    args = parser.parse_args()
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
        report = summarize_registered(rows, roster)
    else:
        report = summarize(rows)
    print(json.dumps(report, indent=2))
