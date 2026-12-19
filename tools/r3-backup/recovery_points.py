"""Synthetic #649 evidence review. No system calls, no approval or signature checks."""
import hashlib
import json

from azazel_r3_backup_review import Blocked, require

# Abstract ranks supplied by a trusted fixture, not product serialization fields.
RANKS = ("high_water", "accepted_grant", "generation", "edge_issuer", "knowledge_clock")
POINTS = ("backup", "before_recovery", "after_recovery")
MAX_ROW = 1024 * 1024


def _unique(fields):
    decoded = dict(fields)
    require(len(decoded) == len(fields), "duplicate JSON key")
    return decoded


def _reject_constant(_):
    raise Blocked("nonfinite JSON")


def _chain(segments, previous):
    """Read complete ordered JSONL from the beginning. Keep one row and one checkpoint."""
    digest = hashlib.sha256()
    count = 0
    last = None
    for stream in segments:
        while True:
            raw = stream.readline(MAX_ROW + 1)
            if raw == b"":
                break
            require(isinstance(raw, bytes) and len(raw) <= MAX_ROW and raw.endswith(b"\n"),
                    "incomplete or oversized row")
            try:
                row = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                                 parse_constant=_reject_constant)
            except (ValueError, RecursionError) as exc:
                raise Blocked("invalid ledger row") from exc
            require(isinstance(row, dict) and "event" in row and "previous_hash" in row,
                    "audit schema")
            seq, value = row.get("sequence"), row.get("event_hash")
            require(type(seq) is int and seq >= 0 and isinstance(value, str) and value,
                    "audit row")
            if last is not None:
                require(seq == last[0] + 1 and row["previous_hash"] == last[1], "audit link")
            count += 1
            digest.update(raw)
            last = (seq, value)
            if previous and count == previous[0]:
                require((count, last, digest.digest()) == previous, "audit prefix")
    require(count and (not previous or count >= previous[0]), "missing audit history")
    return count, last, digest.digest()


def _activation(point, expected):
    require(point.get("activation") is True and point.get("gateway") == "ready", "activation")
    units = point.get("granted")
    require(isinstance(units, dict) and set(units) == set(expected), "grants")
    for name, status in units.items():
        require(isinstance(status, dict), "unit evidence")
        if name in ("azazel-edge-probed", "azazel-edge-probed.service"):
            require(status.get("active") == "inactive" and status.get("result") == "success"
                    and status.get("boot") == point["boot"], "oneshot evidence")
        else:
            require(status.get("active") == "active", "inactive grant")


def review_points(points, *, expected_units, previous_commit, previous_versions, compatible):
    """Check normalized evidence. Never turn missing observations into a pass."""
    require(compatible is True, "compatibility")
    require(isinstance(points, (list, tuple)) and len(points) == 3, "three points")
    require(isinstance(expected_units, (list, tuple)) and expected_units
            and all(isinstance(u, str) and u for u in expected_units)
            and len(set(expected_units)) == len(expected_units), "expected units")
    require(isinstance(previous_commit, str) and len(previous_commit) == 40
            and all(c in "0123456789abcdef" for c in previous_commit), "previous commit")
    require(isinstance(previous_versions, dict)
            and set(previous_versions) == {"azazel-nexus", "azazel-nexus-runtime"}
            and all(isinstance(v, str) and v for v in previous_versions.values()), "versions")
    prefix = ranks = None
    counts = []
    for index, (label, point) in enumerate(zip(POINTS, points)):
        require(isinstance(point, dict) and point.get("point") == label, "point order")
        require(point.get("verified") is True, "audit verification")
        require(isinstance(point.get("boot"), str) and point["boot"], "boot evidence")
        current = point.get("ranks")
        require(isinstance(current, dict) and set(current) == set(RANKS)
                and all(type(current[k]) is int and current[k] >= 0 for k in RANKS), "ranks")
        if ranks is not None:
            require(all(current[k] >= ranks[k] for k in RANKS), "rollback")
        ranks = current.copy()
        segments = point.get("segments")
        require(isinstance(segments, (tuple, list)) and
                all(callable(getattr(s, "readline", None)) for s in segments), "segments")
        prefix = _chain(segments, prefix)
        require(type(point.get("sequence")) is int and
                (point["sequence"], point.get("event_hash")) == prefix[1], "audit head")
        counts.append(prefix[0])
        if index != 1:
            require(point.get("commit") == previous_commit and
                    point.get("versions") == previous_versions, "build mismatch")
    require(points[2]["boot"] not in (points[0]["boot"], points[1]["boot"]), "recovery reboot")
    _activation(points[2], expected_units)
    return tuple(counts)
