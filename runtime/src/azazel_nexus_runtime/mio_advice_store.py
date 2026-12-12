"""The advice ledger's single writer: daily segments, one chain, bounded retention.

The reading and verification rules are `azazel_nexus.mio_advice_ledger`'s;
this module only appends and retires. Bounds (ADR-0030 slice 2, proposed to
the owner): `RETENTION_DAYS` days and `RETENTION_BYTES` in total, whichever
comes first, and `SEGMENT_BYTES` a day. A full segment refuses the append
(`AdviceLedgerFull`): the unit then advises nothing more that day and the
incidents wait; nothing written is dropped to make room.

Retention deletes whole oldest segments only, never the newest and never the
one being written. Before it deletes one it writes that segment's last link
to `retained-boundary.json` (temp file, fsync, rename, fsync of the
directory); verification starts there, so a deletion the boundary does not
name is a break.

Clock guard: a segment is named by the wall clock's UTC day (never before the
newest segment, so the names keep the chain's order), but its age is measured
against the wall clock held to the monotonic time elapsed since this process
first looked, and to the newest segment present at start plus that elapsed
time. A wall clock that jumps forward, before or during a run, therefore
cannot age out more than the real time that passed.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from azazel_nexus.audit import GENESIS_HASH, AuditLedger, AuditUnavailable, canonical_event_bytes
from azazel_nexus.mio_advice_ledger import (
    BOUNDARY, RETENTION_BYTES, RETENTION_DAYS, SEGMENT_BYTES, SEGMENTS, AdviceChain,
    LedgerReading, read_ledger,
)

__all__ = ["AdviceLedgerFull", "AdviceStore"]

DAY_S = 86400
#: The JSON line around an event: sequence, both hashes, keys and newline.
_LINE_OVERHEAD = 256


class AdviceLedgerFull(AuditUnavailable):
    """Today's segment has no room; nothing was written."""


def _day(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d")


def _epoch_of(name: str) -> float:
    return datetime.strptime(name[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()


class AdviceStore:
    """The unit's ledger under `state_dir`; `open()` before `append()`."""

    def __init__(self, state_dir: Path, *, clock=time.time, monotonic=time.monotonic,
                 days: int = RETENTION_DAYS, max_bytes: int = RETENTION_BYTES,
                 segment_bytes: int = SEGMENT_BYTES) -> None:
        self.state_dir = Path(state_dir)
        self.directory = self.state_dir / SEGMENTS
        self.chain = AdviceChain(self.directory)
        self.clock, self.monotonic = clock, monotonic
        self.days, self.max_bytes, self.segment_bytes = days, max_bytes, segment_bytes
        self.head = (0, GENESIS_HASH)
        self._anchor: tuple[float, float] | None = None
        self._newest_at_start: float | None = None

    # -- reading -----------------------------------------------------------

    def open(self) -> LedgerReading:
        """Verify everything retained; refuse a broken or oversized ledger."""
        reading = read_ledger(self.state_dir, require_terminated=True)
        self.head = reading.head
        boundary = self.chain.boundary()
        segments = self.chain.segments(boundary)
        self._newest_at_start = _epoch_of(segments[-1].name) if segments else None
        if boundary is not None:
            # A retirement that crashed after its boundary write and before
            # its unlink: the boundary already retired these.
            for path in self.directory.glob("????-??-??.jsonl"):
                if path.name <= boundary["retired"] and path.is_file() and not path.is_symlink():
                    path.unlink()
        return reading

    def __iter__(self):
        return iter(self.chain)

    # -- the clock ---------------------------------------------------------

    def now(self) -> float:
        """The instant segment ages are measured against (see the clock guard)."""
        wall, elapsed = self.clock(), self.monotonic()
        if self._anchor is None:
            self._anchor = (wall, elapsed)
        start_wall, start_elapsed = self._anchor
        bounded = min(wall, start_wall + (elapsed - start_elapsed) + DAY_S)
        if self._newest_at_start is not None:
            bounded = min(bounded, self._newest_at_start + (elapsed - start_elapsed) + 2 * DAY_S)
        return bounded

    # -- writing -----------------------------------------------------------

    def append(self, event: dict) -> None:
        """Add one event to today's segment and retire what is out of bounds."""
        path = self.directory / f"{_day(self.clock())}.jsonl"
        # A segment dated after today (a clock that ran ahead) stays the
        # newest: the chain's order is the names' order.
        newest = self.chain.segments(self.chain.boundary())
        if newest and newest[-1].name > path.name:
            path = newest[-1]
        size = path.stat().st_size if path.exists() else 0
        if size + len(canonical_event_bytes(event)) + _LINE_OVERHEAD > self.segment_bytes:
            raise AdviceLedgerFull("advice ledger segment full; nothing was written")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        entry = AuditLedger(path, private=True).append(event, chain_from=self.head)
        self.head = (entry.sequence, entry.event_hash)
        self.retain(self.now(), current=path)

    def retain(self, now: float, *, current: Path) -> None:
        boundary = self.chain.boundary()
        segments = [(path, path.stat().st_size) for path in self.chain.segments(boundary)]
        total = sum(size for _, size in segments)
        for index, (path, size) in enumerate(segments[:-1]):
            if path == current:
                continue
            # Its newest record is at most the end of its day: kept at least `days`.
            old = _epoch_of(path.name) + DAY_S < now - self.days * DAY_S
            if not old and total <= self.max_bytes:
                break
            following = segments[index + 1][0]
            self._retire(path, following)
            total -= size

    def _retire(self, path: Path, following: Path) -> None:
        head = AuditLedger(path).head()
        if head == (0, GENESIS_HASH):
            head = self.chain.anchor(self.chain.boundary())
        value = {"sequence": head[0], "hash": head[1], "oldest": following.name,
                 "retired": path.name}
        fd, name = tempfile.mkstemp(dir=self.directory, prefix=".boundary-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(value, stream, sort_keys=True, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.directory / BOUNDARY)
        finally:
            if os.path.exists(name):
                os.unlink(name)
        directory = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        path.unlink()
