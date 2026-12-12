"""Isolated OMS integration fixture; no listener, service registration or control operations."""

import re
import socket
import struct
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    source: str
    trace_id: str
    observed_at: str
    content_digest: str
    availability: str
    execution_state: str
    coverage: str


def project(record: Mapping) -> Evidence:
    """Project Fabric EvidenceRef fields and bounded retention metadata only."""
    fields = {}
    for name in Evidence.__dataclass_fields__:
        value = record.get(name)
        if type(value) is not str or not value or len(value) > 128 or not value.isprintable():
            raise ValueError("invalid evidence field: " + name)
        fields[name] = value
    ref = Evidence(**fields)
    if not re.fullmatch("[a-f0-9]{64}", ref.content_digest):
        raise ValueError("invalid content digest")
    if (ref.availability not in {"available", "missing", "expired", "unavailable"}
            or ref.execution_state not in {"would", "executed", "failed", "unknown"}
            or ref.coverage not in {"complete", "partial", "unknown"}):
        raise ValueError("unknown evidence state")
    if datetime.fromisoformat(ref.observed_at).utcoffset() is None:
        raise ValueError("offset required")
    return ref


def consume_batch(records: Iterable[tuple[int, Mapping]], cursor: int,
                  acknowledge: Callable[[Evidence], bool], save_cursor: Callable[[int], None]) -> int:
    """acknowledge returns True only after durable dedup/candidate or conflict recording."""
    from itertools import islice
    for offset, record in islice(records, 100):
        if offset != cursor + 1:
            break
        if not acknowledge(project(record)):
            break
        save_cursor(offset)
        cursor = offset
    return cursor


def peer_uid(channel: socket.socket) -> int:
    if channel.family != socket.AF_UNIX:
        raise ValueError("local peers only")
    credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", credentials)[1]


def advisory_view(channel: socket.socket, request: dict, *, scopes: Mapping[int, str],
                  admitted: bool, core_reserve_ok: bool, audit_ready: bool,
                  lookup: Callable[[str, str], list[dict]]) -> dict:
    """Read-only console/M.I.O. fixture output; scope comes from the registered peer."""
    scope = scopes.get(peer_uid(channel))
    if scope is None:
        return {"error": "UNAUTHORIZED"}
    if not admitted:
        return {"error": "OMS_DISABLED"}
    if not core_reserve_ok:
        return {"error": "RESOURCE_LIMIT"}
    if not audit_ready:
        return {"error": "AUDIT_UNAVAILABLE"}
    if set(request) != {"op", "term"} or request["op"] != "memory.search":
        return {"error": "INVALID_SCHEMA"}
    term = request["term"]
    if type(term) is not str or not 1 <= len(term) <= 256:
        return {"error": "INVALID_SCHEMA"}
    refs = lookup(scope, term)
    if len(refs) > 5:
        raise ValueError("unbounded response")
    rows = []
    for row in refs:
        limitations = row.get("limitations")
        counter = row.get("counterevidence")
        if (row.get("scope") != scope or not re.fullmatch("[a-f0-9]{64}", str(row.get("digest")))
                or not re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", str(row.get("memory_id")))
                or type(row.get("revision")) is not int or not 1 <= row["revision"] < 2**60
                or type(limitations) is not list or len(limitations) > 4
                or any(item not in ("partial-coverage", "missing-evidence", "stale-copy", "scope-limited")
                       for item in limitations)
                or type(counter) is not list or len(counter) > 3
                or any(not isinstance(item, str) or not re.fullmatch("[0-9a-f]{64}", item) for item in counter)):
            raise ValueError("untrusted result")
        rows.append({key: row[key] for key in ("memory_id", "revision", "digest", "limitations", "counterevidence")})
    return {"advisory_only": True, "results": rows}


def apply_review(channel: socket.socket, *, approvers: frozenset[int], action: str, admitted: bool,
                 reserve_ok: bool, audit: Callable[[str], None], apply: Callable[[], None]) -> str:
    """Synthetic ordering probe. audit returns only after durable append; apply is idempotent."""
    if peer_uid(channel) not in approvers:
        return "UNAUTHORIZED"
    if action not in {"review", "revoke"}:
        return "INVALID_SCHEMA"
    if not admitted:
        return "OMS_DISABLED"
    if action == "review":
        if not reserve_ok:
            return "RESOURCE_LIMIT"
        try:
            audit("review.intent")
        except OSError:
            return "AUDIT_UNAVAILABLE"
    apply()
    try:
        audit(action + ".done")
    except OSError:
        return "AUDIT_RECONCILIATION_REQUIRED"
    return "OK"
