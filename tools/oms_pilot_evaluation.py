"""Summarize matched post-First-Light evaluation records; never activates OMS."""

import argparse
import csv
import json
import math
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


def summarize_registered(rows: list[dict[str, str]], roster: list[dict[str, str]]) -> dict:
    """Retain the pre-registered denominator, including blocks with zero observations."""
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
    observed = {block: {} for block in assignments}
    for row in rows:
        block, arm = row["block"], row["arm"]
        if block not in assignments or arm not in ARMS or arm in observed[block]:
            raise ValueError("unexpected or duplicate observation")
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
    args = parser.parse_args()
    with args.observations.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if args.roster:
        with args.roster.open(encoding="utf-8", newline="") as stream:
            report = summarize_registered(rows, list(csv.DictReader(stream)))
    else:
        report = summarize(rows)
    print(json.dumps(report, indent=2))
