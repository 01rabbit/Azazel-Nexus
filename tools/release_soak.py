"""Count documented alpha R5 intervals offline. This cannot approve a release."""
import json
import re
import sys

TARGET = 48 * 3600
LIMIT = 1 << 20
CHECKS = ("activation_complete", "same_grants", "services_active", "gateway_ready",
          "audit_verified", "audit_continues", "no_unplanned_stop", "no_withdrawal",
          "no_unplanned_restart", "no_ap_recurrence")


def require(condition):
    if not condition:
        raise ValueError("invalid or adverse observation")


def number(value):
    require(type(value) is int and 0 <= value < 2 ** 63)
    return value


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def count(record, candidate):
    require(type(record) is dict and set(record) == {"schema", "renewal", "intervals"})
    require(record["schema"] == "nexus-r5-review/1")
    require(re.fullmatch("[0-9a-f]{40}", candidate) and candidate != "0" * 40)
    require(type(record["renewal"]) is bool)
    rows = record["intervals"]
    require(type(rows) is list and 1 <= len(rows) <= 3)
    boots = set()
    total = 0
    previous_end = None
    previous_seq = None
    for index, row in enumerate(rows):
        require(type(row) is dict and set(row) == {
            "commit", "boot", "start", "end", "runtime", "audit_start", "audit_end",
            "reason", *CHECKS,
        })
        require(row["commit"] == candidate)
        require(all(row[field] is True for field in CHECKS))
        require(row["reason"] == ("start" if not index else "renewal_reboot"))
        boot = number(row["boot"])
        require(boot not in boots)
        boots.add(boot)
        start, end = number(row["start"]), number(row["end"])
        elapsed = number(row["runtime"])
        require(0 < elapsed <= end - start)
        first, last = number(row["audit_start"]), number(row["audit_end"])
        require(last >= first)
        if index:
            require(start > previous_end and first >= previous_seq)
        total += elapsed
        previous_end, previous_seq = end, last
    # Preserve partial progress across the two planned reboots. A renewal
    # cannot be credited before the second restart has been checked.
    require(not record["renewal"] or len(rows) == 3)
    return total, record["renewal"]


def main(argv=None, source=None):
    argv = sys.argv[1:] if argv is None else argv
    source = sys.stdin.buffer if source is None else source
    try:
        require(len(argv) == 1)
        data = source.read(LIMIT + 1)
        require(len(data) <= LIMIT)
        record = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
        seconds, renewed = count(record, argv[0])
    except (ValueError, TypeError, OSError, OverflowError, RecursionError):
        print("BLOCK: check evidence and incident record", file=sys.stderr)
        return 2
    ready = seconds >= TARGET and renewed
    print(json.dumps({"documented_seconds": seconds, "remaining_seconds": max(0, TARGET - seconds),
                      "renewal_recorded": renewed, "review": "hold" if ready else "pending"}))
    return 1  # A summary alone never establishes continuous operation.


if __name__ == "__main__":
    sys.exit(main())
