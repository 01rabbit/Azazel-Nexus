"""Summarize redacted OMS-021 search measurements from the admitted pilot operator."""

import argparse
import csv
import json
import math
import re
from collections import Counter
from collections.abc import Iterable
from decimal import Decimal
from pathlib import Path

DIGEST = re.compile("[a-f0-9]{64}")
FIELDS = {"sample", "latency_ms", "expected_digest", "returned_digest", "coverage", "truncated"}


def summarize(rows: Iterable[dict[str, str]]) -> dict:
    times = []
    samples = set()
    counts = Counter()
    for row in rows:
        if set(row) != FIELDS or any(not isinstance(value, str) for value in row.values()):
            raise ValueError("invalid measurement columns")
        sample = row["sample"]
        if not sample or sample in samples:
            raise ValueError("missing or duplicate sample")
        samples.add(sample)
        if not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,9})?", row["latency_ms"]):
            raise ValueError("invalid latency")
        times.append(Decimal(row["latency_ms"]))
        expected, returned = row["expected_digest"], row["returned_digest"]
        if any(value and not DIGEST.fullmatch(value) for value in (expected, returned)):
            raise ValueError("invalid citation digest")
        if row["coverage"] not in ("complete", "partial", "unknown") or row["truncated"] not in ("yes", "no"):
            raise ValueError("invalid coverage or truncation")
        counts["coverage_gaps"] += row["coverage"] != "complete"
        counts["truncated"] += row["truncated"] == "yes"
        counts["missing_citations"] += bool(expected and not returned)
        counts["unexpected_citations"] += bool(returned and returned != expected)
    if not times:
        raise ValueError("empty measurement series")
    times.sort()
    p95 = times[math.ceil(95 * len(times) / 100) - 1]
    return {"samples": len(times), "p95_ms": str(p95), "within_200ms_target": p95 <= 200, **counts}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("measurements", type=Path)
    args = parser.parse_args()
    with args.measurements.open(encoding="utf-8", newline="") as stream:
        print(json.dumps(summarize(csv.DictReader(stream)), indent=2))
