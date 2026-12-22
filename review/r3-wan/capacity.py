"""Offline CF-20 capacity arithmetic. Never discover disks or authorize I/O."""
import json
import sys

GIB = 1 << 30
FULL = 256 * GIB
STATE = 24 * GIB
SELECTED = 4 * GIB
PRE = FULL + STATE
ADDED = STATE + SELECTED


def check(ok):
    if not ok:
        raise ValueError("invalid evidence")


def exact(obj, keys):
    check(type(obj) is dict and set(obj) == set(keys))


def positive(n):
    check(type(n) is int and 0 < n < 1 << 63)


def assess(plan, *, post_sets=1):
    """Before capture, account for one baseline and retained POST sets."""
    positive(post_sets)
    if post_sets > 2:
        return "HOLD_RETENTION"
    exact(plan, ("source", "primary", "replica", "scratch", "space",
                 "restore_bytes", "return_bytes", "raw_bytes", "payload_bytes"))
    names = [plan[k] for k in ("source", "primary", "replica", "scratch")]
    # Local ordinal aliases for independently verified physical failure domains.
    for n in names:
        positive(n)
    source, primary, replica, scratch = names
    check(len(set(names[:3])) == 3 and scratch not in (source, primary))
    exact(plan["space"], {str(n) for n in names[1:]})
    available = {}
    for name, info in plan["space"].items():
        exact(info, ("usable", "reserve"))
        positive(info["usable"])
        positive(info["reserve"])
        available[int(name)] = info["usable"] - info["reserve"]

    raw, payload = plan["raw_bytes"], plan["payload_bytes"]
    returned, restored = plan["return_bytes"], plan["restore_bytes"]
    for n in (raw, payload, returned, restored):
        positive(n)
    check(raw <= payload < FULL and returned >= FULL and restored >= raw)

    def fits(extra):
        required = {primary: PRE + extra, replica: PRE + extra}
        required[scratch] = required.get(scratch, 0) + returned + restored
        return all(available[k] >= v for k, v in required.items())

    if not fits(0):
        return "HOLD_PRE"
    if not fits(ADDED * post_sets):
        return "HOLD_POST"
    return "SPACE_ONLY"


def unique(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result)
        result[key] = value
    return result


def main():
    try:
        data = sys.stdin.buffer.read(65537)
        check(len(data) <= 65536)
        result = assess(json.loads(data, object_pairs_hook=unique))
    except Exception:
        result = "HOLD_UNKNOWN"
    print(result)
    return 0 if result == "SPACE_ONLY" else 1


if __name__ == "__main__":
    sys.exit(main())
