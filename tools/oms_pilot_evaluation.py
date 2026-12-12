"""Summarize matched post-First-Light evaluation records; never activates OMS."""

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import median

ARMS = ("A", "B", "C", "D")


def summarize(rows: list[dict[str, str]]) -> dict:
    """Each block contains one held-out matched observation for each arm."""
    blocks = defaultdict(dict)
    for row in rows:
        block, arm = row["block"], row["arm"]
        if not block or arm not in ARMS or arm in blocks[block]:
            raise ValueError("invalid or duplicate observation")
        duration, latency, score = (float(row[k]) for k in ("investigation_s", "edge_p95_ms", "quality"))
        if not all(math.isfinite(v) for v in (duration, latency, score)) or min(duration, latency) <= 0 or not 0 <= score <= 4:
            raise ValueError("invalid measurement")
        blocks[block][arm] = (duration, latency, score)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    args = parser.parse_args()
    with args.observations.open(encoding="utf-8", newline="") as stream:
        print(json.dumps(summarize(list(csv.DictReader(stream))), indent=2))
