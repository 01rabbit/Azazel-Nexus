"""Read and verify the M.I.O. advice ledger (ADR-0030 D2, D3; slice 2).

The advice unit's ledger is a directory of daily `YYYY-MM-DD.jsonl` segments
with one hash chain running through all of them, the shape of entryd's route
ledger (`route_ledger`): a segment's first entry chains onto the last hash of
the segment before it, so a deleted or reordered file is a break, not a
shorter chain. Retention deletes whole oldest segments only, after the
writer durably records the retired segment's last link in
`retained-boundary.json`; verification starts there.

Retention (slice 2, an owner question in its pull request): at most
`RETENTION_DAYS` days and `RETENTION_BYTES` in total, whichever comes first,
and `SEGMENT_BYTES` a day. The advice is a record a person reads; it is not
evidence of what Edge did, which stays in intake's and the explainer's
ledgers under their own retention.

`read_ledger` is the strict reader. It refuses:

- a segment or a total over its byte bound, before reading a line;
- a broken chain, a boundary that does not match the oldest segment, or a
  boundary in any shape but the one the writer writes;
- an event type this build does not write, and any event outside its closed
  shape: `mio.advice` through `mio_advice.read_advice_event`, the loop
  protocol's admissions and refusals, and the unit's own refusals.

A ledger slice 1 wrote as one file (`advice.jsonl`, beside the segment
directory) is verified in full and read the same way; it is never written
again and never pruned (accepted and kept, as every older record here).

This module only reads. The writer is
`azazel_nexus_runtime.mio_advice_store`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .audit import GENESIS_HASH, AuditChainBroken, AuditLedger
from .loop_protocol import ADMISSION_EVENT, DESTINATIONS, RECORD_CLASSES, REFUSALS
from .mio_advice import (
    ADVICE_EVENT, ADVICE_REFUSALS, ADVICE_REFUSED_EVENT, AUTHORITY, AdviceRefused,
    read_advice_event,
)
from .route_ledger import BOUNDARY, RouteChain, read_boundary, segment_paths

__all__ = [
    "BOUNDARY",
    "EVENT_TYPES",
    "LEGACY",
    "RETENTION_BYTES",
    "RETENTION_DAYS",
    "SEGMENTS",
    "SEGMENT_BYTES",
    "AdviceLedgerRefused",
    "LedgerReading",
    "read_ledger",
]

#: Segment directory and slice 1's single file, both under the unit's state
#: directory (`/var/lib/azazel/state/mio-advice`).
SEGMENTS = "segments"
LEGACY = "advice.jsonl"

#: Proposed bound, like the decoy's contact records (ADR-0029 Q4): 30 days.
RETENTION_DAYS = 30
#: One advice with its loop admissions is about 8 KB; a day's segment holds
#: about a thousand. A full segment defers advice to the next day; it never
#: drops a written record.
SEGMENT_BYTES = 8 * 1024 * 1024
#: Whatever the node's age, start-up verification reads at most this much.
RETENTION_BYTES = 64 * 1024 * 1024
#: Slice 1's single file is bounded only by how long slice 1 ran.
LEGACY_BYTES = RETENTION_BYTES

EVENT_TYPES = (ADMISSION_EVENT, ADVICE_EVENT, ADVICE_REFUSED_EVENT)

_HASH = re.compile(r"[0-9a-f]{64}")
_INCIDENT = re.compile(r"inc-[0-9a-f]{16}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_ADMISSION_KEYS = {"event_type", "record_class", "admitted", "reason", "schema_version",
                   "digest", "destination", "incident_ref"}
_REFUSED_KEYS = {"event_type", "incident_id", "reason", "authority", "generated_at"}


class AdviceLedgerRefused(ValueError):
    """The advice ledger is broken, oversized or carries a record this build does not write."""


@dataclass
class LedgerReading:
    """What a verified ledger holds."""

    #: `(sequence, hash)` of the newest record, or the boundary, or genesis.
    head: tuple[int, str]
    #: Read `mio.advice` events, oldest first (slice 1's file first).
    advice: list = field(default_factory=list)
    #: Every incident advised or refused, so each is advised once.
    seen: set = field(default_factory=set)
    segments: int = 0
    total_bytes: int = 0
    legacy: bool = False


class AdviceChain(RouteChain):
    """The retained segments, with only the boundary shape the writer writes."""

    def boundary(self) -> dict | None:
        value = read_boundary(self.directory)
        if value is not None and ("legacy" in value or not segment_paths_match(value["retired"])):
            raise AuditChainBroken("advice boundary is malformed")
        return value


def segment_paths_match(name: str) -> bool:
    return re.fullmatch(r"\d{4}-\d{2}-\d{2}\.jsonl", name) is not None


def _check_admission(event: dict) -> None:
    if set(event) != _ADMISSION_KEYS:
        raise ValueError("admission keys")
    if event["record_class"] not in (*RECORD_CLASSES, "unknown") or type(event["admitted"]) is not bool:
        raise ValueError("admission class")
    if event["admitted"]:
        if (event["reason"] != "" or event["destination"] not in DESTINATIONS
                or type(event["digest"]) is not str or not _HASH.fullmatch(event["digest"])):
            raise ValueError("admitted")
    elif (event["reason"] not in REFUSALS or event["destination"] is not None
          or event["digest"] is not None):
        raise ValueError("refused")
    version = event["schema_version"]
    if version is not None and (type(version) is not str or not 0 < len(version) <= 64):
        raise ValueError("schema_version")
    ref = event["incident_ref"]
    if ref is not None and (type(ref) is not str or not 0 < len(ref) <= 160):
        raise ValueError("incident_ref")


def _check_refused(event: dict) -> None:
    if (set(event) != _REFUSED_KEYS or event["reason"] not in ADVICE_REFUSALS
            or event["authority"] != AUTHORITY
            or type(event["incident_id"]) is not str or not _INCIDENT.fullmatch(event["incident_id"])
            or type(event["generated_at"]) is not str or not _TIME.fullmatch(event["generated_at"])):
        raise ValueError("advice refusal")


def read_event(event: Any) -> dict:
    """One ledger event in its closed shape; raises `AdviceLedgerRefused`."""
    try:
        if type(event) is not dict or event.get("event_type") not in EVENT_TYPES:
            raise ValueError("event type")
        if event["event_type"] == ADVICE_EVENT:
            return read_advice_event(event)
        if event["event_type"] == ADMISSION_EVENT:
            _check_admission(event)
        else:
            _check_refused(event)
    except (AdviceRefused, ValueError, TypeError, KeyError):
        raise AdviceLedgerRefused("advice_ledger_event_refused") from None
    return event


def _take(reading: LedgerReading, event: dict) -> None:
    read_event(event)
    if event["event_type"] in (ADVICE_EVENT, ADVICE_REFUSED_EVENT):
        reading.seen.add(event["incident_id"])
    if event["event_type"] == ADVICE_EVENT:
        reading.advice.append(event)


def _size(path: Path) -> int:
    info = path.lstat()
    if not path.is_file() or path.is_symlink():
        raise AdviceLedgerRefused("advice_ledger_not_a_file")
    return info.st_size


def read_ledger(state_dir: Path, *, require_terminated: bool = False) -> LedgerReading:
    """Verify and read the whole retained ledger under `state_dir`.

    Raises `AdviceLedgerRefused` for anything outside the bounds and shapes
    above, including a chain that does not verify. `require_terminated` is
    the writer's start check: a torn last line is refused.
    """
    state_dir = Path(state_dir)
    reading = LedgerReading(head=(0, GENESIS_HASH))
    try:
        legacy = state_dir / LEGACY
        if legacy.exists() or legacy.is_symlink():
            if _size(legacy) > LEGACY_BYTES:
                raise AdviceLedgerRefused("advice_ledger_oversized")
            old = AuditLedger(legacy)
            old.verify(require_terminated=require_terminated)
            for entry in old:
                _take(reading, entry.event)
            reading.legacy = True
        directory = state_dir / SEGMENTS
        chain = AdviceChain(directory)
        boundary = chain.boundary()
        paths = chain.segments(boundary)
        sizes = [_size(path) for path in paths]
        if any(size > SEGMENT_BYTES for size in sizes) or sum(sizes) > RETENTION_BYTES + SEGMENT_BYTES:
            raise AdviceLedgerRefused("advice_ledger_oversized")
        reading.head = chain.verify(lambda entry: _take(reading, entry.event),
                                    require_terminated=require_terminated)
        reading.segments, reading.total_bytes = len(paths), sum(sizes)
    except AdviceLedgerRefused:
        raise
    except (AuditChainBroken, OSError, ValueError) as exc:
        raise AdviceLedgerRefused(f"advice_ledger_broken: {type(exc).__name__}") from None
    return reading


def all_segments(state_dir: Path) -> tuple[Path, ...]:
    """Every segment file under `state_dir`, retired or not (for the writer)."""
    return segment_paths(Path(state_dir) / SEGMENTS)
