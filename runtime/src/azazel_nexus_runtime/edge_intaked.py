"""Receive Edge observations only; the explainer forwards selected audit transitions."""

from __future__ import annotations

import grp
import hashlib
import io
import json
import os
import pwd
import queue
import re
import selectors
import signal
import stat
import sys
import tempfile
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from azazel_nexus import decoy_intake
from azazel_nexus.audit import GENESIS_HASH, AuditChainBroken, AuditLedger
from azazel_nexus.edge_intake import (
    MAX_LINE,
    MAX_OPEN,
    SEVERE_SEVERITY,
    STATUS_SCHEMA,
    EdgeEventRefused,
    EvidenceRecord,
    ForwardStats,
    IncidentTracker,
    canonical,
    parse_edge_line,
)
from azazel_nexus.observation_status import ObservationState, observation_state
from azazel_nexus.store_dirs import store_directory

from .principal import peer_credentials
from .status_snapshot import UiCopy
from .transport import bind_socket

MAX_CONNECTIONS = 64
# Connections finished at accept time per listener batch. Each costs at most
# RECV_ROUNDS reads of a 16 KiB line; the cap keeps one batch from starving
# registered readers and deadlines. The rest are registered as before.
MAX_INLINE = 64
RECV_ROUNDS = 8
# Records between acceptance and disk. Large enough to hold what an Edge
# forwarding thread (1024 lines) plus a full listen backlog (512) deliver at
# once after the intake resumes; a record is about 1-2 KiB, so a full queue
# stays a few MiB under MemoryMax. A load test lost 83% of that burst at 256.
QUEUE_SIZE = 2048
READ_DEADLINE_S = 2
# Edge observations are processed in the order their connections were
# accepted (#327), which is Edge's send order: one forwarding thread opens
# one connection per line, in observation order, and the kernel hands
# connections over first in, first out. A line read sooner from a later
# connection waits for every earlier connection to finish, at most this long
# for each, and never past REORDER_HELD lines held behind one. Edge's clock is
# not used for this. A connection still unfinished after the wait no longer
# holds the others; its line, if one comes, is processed when it is read.
REORDER_WAIT_S = 0.25
REORDER_HELD = 1024
LISTEN_BACKLOG = 512
STATUS_INTERVAL_S = 5
RETENTION_BYTES = 256 * 1024 * 1024
RETENTION_DAYS = 14
SEGMENT_BYTES = 64 * 1024 * 1024
INCIDENT_SEGMENT_BYTES = 16 * 1024 * 1024
TRUNCATION_RESERVE = 1024
# The tail of each incident segment is kept for severe incidents (severity <=
# SEVERE_SEVERITY) and control records, so ordinary churn while evidence is
# full cannot use up the day before a severity 1 incident arrives. Only a
# severe opening, a fall in recorded severity, a severe close and control
# records use it; a severe incident's routine refresh does not. A fall is
# measured against the severity this ledger recorded for the incident, so an
# incident it never recorded cannot claim the reserve with a severe update;
# the tracker lets an ordinary incident's severity fall into the severe range
# only after it took a severe opening.
SEVERE_RESERVE = 1024 * 1024
LEDGER_RECOVERED = "edge.incident.ledger_recovered"
RESERVED_CONTROL = frozenset({"edge.incident.reset", "edge.incident.truncated",
                              "edge.incident.retention", LEDGER_RECOVERED})
# A torn incident tail (bytes after the last newline of the last segment, left
# by a power cut during the shutdown batch) is recovered only up to this size:
# the explainer refuses any ledger line longer than this, so no record this
# ledger writes is longer. Anything larger is not one torn record.
TORN_TAIL_MAX = 64 * 1024
# Quarantined tails held before recovery refuses again and needs the
# operator: at most 64 x 64 KiB = 4 MiB in the private state area.
QUARANTINE_MAX = 64
SEGMENT_NAME = re.compile(r"\d{4}-\d{2}-\d{2}\.jsonl", re.ASCII)
# <segment>.<offset of the cut>.<sha256 of the bytes>.(pending|torn)
QUARANTINED = re.compile(r"\d{4}-\d{2}-\d{2}\.jsonl\.\d{1,12}\.[0-9a-f]{64}\.(pending|torn)", re.ASCII)
WORKER_JOIN_S = 20
# How often the writer reads the decoy's contacts file (ADR-0029 D6, Q12):
# a quarter of the decoy's write interval, so no write is missed.
DECOY_POLL_S = decoy_intake.INTERVAL_S / 4
# The decoy's contacts are their own record class, in their own ledger leaf
# of the intake's private state, never in the incident ledger the explainer
# reads: Nexus opens no incident from them (ADR-0029 D6).
DECOY_LEAF = "decoy-contacts"
# How far a segment's day may run ahead of the clock. During a run the clock
# is also held to monotonic elapsed time from the first write, so a forward
# jump cannot create a future segment; one found anyway (written while the
# clock was already wrong at start) is reported as segment_from_future.
FUTURE_SEGMENT_S = 86400
# A node without an RTC boots with its clock behind (the last shutdown time,
# or earlier) and steps it forward once time sync arrives, usually within
# minutes. While both the anchor and now are within this much elapsed time
# since boot, a step past the bound re-anchors instead of being held, so the
# whole run is not dated days behind. Later in uptime the bound holds; this
# is chosen over ordering the unit after time-sync.target, which waits only
# when a wait-sync service is enabled and then delays the intake that Edge
# writes to for as long as an offline node has no time source.
CLOCK_SETTLE_S = 900
# Elapsed time that also counts a suspend, which CLOCK_MONOTONIC does not, so
# a resumed node does not keep writing to a segment days behind.
ELAPSED = (
    (lambda: time.clock_gettime(time.CLOCK_BOOTTIME))
    if hasattr(time, "CLOCK_BOOTTIME") else time.monotonic
)


class SegmentFull(Exception):
    """A daily ceiling refuses this append, without poisoning tomorrow's writer."""

    def __init__(self, code):
        self.code = code


class DailySegments:
    """Delete oldest whole segments, always keeping newest and active paths."""

    def __init__(
        self, root, leaf, *, max_bytes=RETENTION_BYTES,
        days=RETENTION_DAYS, segment_bytes=SEGMENT_BYTES, mode=0o700,
        monotonic=ELAPSED,
    ):
        self.directory = root / leaf
        store_directory(self.directory, mode)
        self.max_bytes, self.days = max_bytes, days
        self.segment_bytes = segment_bytes
        self.monotonic = monotonic
        self.current = None
        self.age_anchor = None
        self.clock_anchor = None
        self.last_now = None
        self.future_segment = False

    def path_at(self, now):
        day = datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%d")
        return self.directory / (day + ".jsonl")

    def bounded(self, now):
        """Hold a wall-clock time to monotonic elapsed time since the first one."""
        instant = self.monotonic()
        if self.clock_anchor is not None:
            wall, anchor = self.clock_anchor
            if (instant < CLOCK_SETTLE_S
                    and now > wall + instant - anchor + FUTURE_SEGMENT_S):
                self.clock_anchor = None
        if self.clock_anchor is None:
            self.clock_anchor = (now, instant)
        wall, anchor = self.clock_anchor
        self.last_now = min(now, wall + instant - anchor + FUTURE_SEGMENT_S)
        return self.last_now

    def retain(self):
        segments = []
        for path in self.directory.glob("????-??-??.jsonl"):
            try:
                day = (
                    datetime.strptime(path.stem, "%Y-%m-%d")
                    .replace(tzinfo=UTC)
                    .timestamp()
                )
            except ValueError:
                continue
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise OSError("intake segment refused")
            segments.append((day, path, info.st_size))
        segments.sort()
        if not segments:
            return
        # received_at/wall-clock jumps alone cannot age out stored observations.
        newest_day = segments[-1][0]
        # A segment dated beyond the clock was written while the clock ran
        # ahead; it must not become the age reference after a restart.
        self.future_segment = (self.last_now is not None
                               and newest_day > self.last_now + FUTURE_SEGMENT_S)
        if self.age_anchor is None:
            reference = newest_day
            if self.last_now is not None:
                reference = min(reference, self.last_now + FUTURE_SEGMENT_S)
            self.age_anchor = (reference, self.monotonic())
        anchor_day, anchor_time = self.age_anchor
        # Allow a normal midnight rollover, but not years of ageing from a
        # single forward wall-clock jump during this run.
        age_day = min(
            newest_day, anchor_day + self.monotonic() - anchor_time + 86400
        )
        if self.last_now is not None:
            age_day = min(age_day, self.last_now + FUTURE_SEGMENT_S)
        total = sum(size for _, _, size in segments)
        for day, path, size in segments[:-1]:
            if path == self.current:
                continue
            if day < age_day - self.days * 86400 or total > self.max_bytes:
                self.before_delete(path)
                path.unlink()
                total -= size

    def before_delete(self, path):
        pass

    def open_segment(self, path, mode):
        created = not path.exists()
        fd = os.open(
            path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            mode,
        )
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("intake segment refused")
            os.fchmod(fd, mode)
            if created:
                directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            return fd
        except BaseException:
            os.close(fd)
            raise


class EvidenceStore(DailySegments):
    """Rotate whole daily segments; never rewrite retained evidence."""

    full_code = "evidence_segment_full"

    def __init__(self, root, leaf="evidence", **limits):
        super().__init__(root, leaf, **limits)

    def prepare(self, now):
        # Probe actual append access before READY, including an existing segment.
        path = self.path_at(self.bounded(now))
        self.current = path
        existed = path.exists()
        os.close(self.open_segment(path, 0o640))
        if not existed:
            path.unlink()
        self.retain()

    def append(self, record):
        path = self.path_at(self.bounded(record.received_at))
        self.current = path
        self.retain()
        data = canonical(record.as_dict()) + b"\n"
        fd = self.open_segment(path, 0o640)
        try:
            if os.fstat(fd).st_size + len(data) > self.segment_bytes:
                raise SegmentFull(self.full_code)
            if os.write(fd, data) != len(data):
                raise OSError("evidence append incomplete")
            os.fsync(fd)
        finally:
            os.close(fd)
        self.retain()


class IncidentLedgerTorn(Exception):
    """An unterminated segment that automatic recovery may not repair."""


class IncidentLedger(DailySegments):
    """One chain through retained daily segments, with a durable left boundary."""

    def __init__(self, root, now, *, leaf="incidents", severe_reserve=SEVERE_RESERVE,
                 quarantine=None, mode=0o2750, **limits):
        limits.setdefault("segment_bytes", INCIDENT_SEGMENT_BYTES)
        super().__init__(root, leaf, mode=mode, **limits)
        self.severe_reserve = severe_reserve
        # Private directory for torn tails; None refuses a torn tail as before.
        self.quarantine = quarantine
        self.recovered = 0
        if quarantine is not None:
            self._open_quarantine()
        # Lowest severity recorded per open incident, so only a fall in
        # severity (not a routine refresh or an unknown incident) may use the
        # severe reserve. Closes remove entries even when they cannot be
        # recorded, so this follows the tracker's bounded open set.
        self.severities = {}
        self.ledger = None
        self.boundary = self.directory / "retained-boundary.json"
        self.head = (0, GENESIS_HASH)
        paths = sorted(self.directory.glob("????-??-??.jsonl"))
        if self.boundary.exists():
            boundary = json.loads(self.boundary.read_bytes())
            oldest = self.directory / boundary["oldest"]
            if (oldest not in paths or oldest.name != boundary["oldest"] or
                    boundary["deleted"] >= oldest.name or
                    type(boundary["sequence"]) is not int or boundary["sequence"] < 0 or
                    not isinstance(boundary["hash"], str) or len(boundary["hash"]) != 64):
                raise AuditChainBroken("retained incident boundary is missing")
            self.head = (boundary["sequence"], boundary["hash"])
            # A crash after the durable boundary but before unlink is safe:
            # only the prefix explicitly retired by that boundary is removed.
            for path in paths:
                if path.name <= boundary["deleted"]:
                    path.unlink()
            paths = sorted(self.directory.glob("????-??-??.jsonl"))
            if not paths or paths[0] != oldest:
                raise AuditChainBroken("retained incident boundary does not match")
        recorded = set()
        for path in paths:
            try:
                self.check_segment(path)
            except IncidentLedgerTorn:
                # Only the newest segment can be torn by an interrupted append;
                # a torn older one is damage, not a power cut.
                if path != paths[-1] or self.quarantine is None:
                    raise
                self._recover(path)
            for entry in AuditLedger(path, private=True, file_mode=0o640):
                if (entry.sequence != self.head[0] + 1 or
                        entry.previous_hash != self.head[1] or
                        entry.recomputed() != entry.event_hash):
                    raise AuditChainBroken("incident chain does not continue")
                self.head = (entry.sequence, entry.event_hash)
                if entry.event.get("event_type") == LEDGER_RECOVERED:
                    # Short torn tails share a record's opening bytes, so the
                    # digest alone does not name one recovery.
                    recorded.add((entry.event.get("segment"), entry.event.get("offset"),
                                  entry.event.get("sha256")))
        self.current = paths[-1] if paths else None
        self.select(now)
        if self.quarantine is not None:
            self._record_recoveries(recorded, now)
        self.retain()

    def _open_quarantine(self):
        store_directory(self.quarantine, 0o700)
        fd = os.open(self.quarantine, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            # It may hold addresses from a torn record: owner only.
            os.fchmod(fd, 0o700)
        finally:
            os.close(fd)
        # A temporary file left by a power cut before its rename names nothing.
        for stale in self.quarantine.glob(".torn-*"):
            stale.unlink()

    def _held(self):
        return sorted(path for path in self.quarantine.iterdir()
                      if QUARANTINED.fullmatch(path.name))

    def _fsync_quarantine(self):
        fd = os.open(self.quarantine, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _recover(self, path):
        """Quarantine a torn tail after a verified prefix, then cut it off.

        Refuses (IncidentLedgerTorn, as without recovery) unless the bytes
        after the last newline are bounded and every complete line before
        them continues the chain from the previous segment. Each step is
        durable before the next, so a power cut here is redone on restart:
        quarantine first (idempotent for the same bytes), then truncate,
        then `_record_recoveries` writes the chain record and only then
        marks the quarantined file done.
        """
        # The name must be one the quarantine bound and the record can name.
        if not SEGMENT_NAME.fullmatch(path.name):
            raise IncidentLedgerTorn()
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > self.segment_bytes:
                raise IncidentLedgerTorn()
            chunks, remaining = [], info.st_size
            while remaining > 0:
                chunk = os.read(fd, min(remaining, 1 << 20))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            cut = data.rfind(b"\n") + 1
            tail = data[cut:]
            if not tail or len(tail) > TORN_TAIL_MAX:
                raise IncidentLedgerTorn()
            head, parser = self.head, AuditLedger(path)
            try:
                # The same line splitting AuditLedger.__iter__ applies to a file.
                lines = io.TextIOWrapper(io.BytesIO(data[:cut]), encoding="utf-8")
                for number, line in enumerate(lines, start=1):
                    if not line.strip():
                        continue
                    entry = parser._parse(line, f"line {number}")
                    if (entry.sequence != head[0] + 1 or entry.previous_hash != head[1] or
                            entry.recomputed() != entry.event_hash):
                        raise AuditChainBroken("incident chain does not continue")
                    head = (entry.sequence, entry.event_hash)
            except (AuditChainBroken, UnicodeDecodeError):
                raise IncidentLedgerTorn() from None
            def unchanged():
                after = os.fstat(fd)
                return (after.st_ino, after.st_dev, after.st_size) == (
                    info.st_ino, info.st_dev, len(data))

            if not unchanged():
                raise IncidentLedgerTorn()
            digest = hashlib.sha256(tail).hexdigest()
            name = f"{path.name}.{cut}.{digest}"
            created = False
            pending = self.quarantine / (name + ".pending")
            if os.path.lexists(self.quarantine / (name + ".torn")):
                # These bytes were already recovered here once; tearing again at
                # the same place is not an interrupted append.
                raise IncidentLedgerTorn()
            if os.path.lexists(pending):
                # Written before a power cut that came before the truncation.
                if (not stat.S_ISREG(pending.lstat().st_mode) or
                        hashlib.sha256(pending.read_bytes()).hexdigest() != digest):
                    raise IncidentLedgerTorn()
            else:
                if len(self._held()) >= QUARANTINE_MAX:
                    raise IncidentLedgerTorn()
                held, temporary = tempfile.mkstemp(dir=self.quarantine, prefix=".torn-")
                try:
                    with os.fdopen(held, "wb") as stream:
                        os.fchmod(stream.fileno(), 0o600)
                        stream.write(tail)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.rename(temporary, pending)
                    created = True
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
                self._fsync_quarantine()
            # Cut only the file that was verified, still exactly as it was
            # read; otherwise leave no quarantine that a later start would
            # record as a recovery that never happened.
            if not unchanged():
                if created:
                    pending.unlink()
                    self._fsync_quarantine()
                raise IncidentLedgerTorn()
            os.ftruncate(fd, cut)
            os.fsync(fd)
        finally:
            os.close(fd)

    def _record_recoveries(self, recorded, now):
        """Put each quarantined tail on the chain once, then mark it done."""
        for pending in self._held():
            if pending.suffix != ".pending":
                continue
            segment, offset, digest = pending.stem.rsplit(".", 2)
            if (segment, int(offset), digest) not in recorded:
                try:
                    self.append({"event_type": LEDGER_RECOVERED, "at": now,
                                 "segment": segment, "offset": int(offset),
                                 "torn_bytes": pending.stat().st_size,
                                 "sha256": digest}, now)
                except SegmentFull:
                    # No room today: kept pending, recorded on a later start.
                    continue
            os.rename(pending, pending.with_suffix(".torn"))
            self._fsync_quarantine()
        self.recovered = len(self._held())

    def check_segment(self, path):
        if not stat.S_ISREG(path.lstat().st_mode):
            raise OSError("intake segment refused")
        with path.open("rb") as stream:
            size = stream.seek(0, os.SEEK_END)
            if size > self.segment_bytes:
                raise OSError("incident segment exceeds ceiling")
            if size:
                stream.seek(-1, os.SEEK_END)
                if stream.read(1) != b"\n":
                    raise IncidentLedgerTorn()

    def before_delete(self, path):
        paths = sorted(self.directory.glob("????-??-??.jsonl"))
        following = paths[paths.index(path) + 1]
        head = AuditLedger(path, private=True, file_mode=0o640).head()
        # An empty segment contributes no link; preserve the prior boundary.
        if head == (0, GENESIS_HASH) and self.boundary.exists():
            previous = json.loads(self.boundary.read_bytes())
            head = (previous["sequence"], previous["hash"])
        value = {"oldest": following.name, "sequence": head[0], "hash": head[1],
                 "deleted": path.name}
        fd, name = tempfile.mkstemp(dir=self.directory, prefix=".boundary-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical(value) + b"\n")
                os.fchmod(stream.fileno(), 0o640)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.boundary)
            directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def select(self, now):
        path = self.path_at(self.bounded(now))
        # A backwards clock must not insert entries before the chain head.
        # This also keeps appending to a segment from the future: the chain
        # continues only there, and status reports segment_from_future.
        if self.current is not None:
            path = max(path, self.current)
        if path == self.current and self.ledger is not None:
            return
        fd = self.open_segment(path, 0o640)
        os.close(fd)
        self.check_segment(path)
        self.current, self.ledger = path, AuditLedger(path, private=True, file_mode=0o640)
        self.truncated = any(
            entry.event.get("event_type") == "edge.incident.truncated"
            for entry in self.ledger
        )

    def _append(self, event, *, sync):
        entry = self.ledger.append(event, chain_from=self.head, sync=sync)
        self.head = (entry.sequence, entry.event_hash)

    def append(self, event, now, *, sync=True):
        self.select(now)
        # Keep room for one durable gap marker even when a transition is lost.
        required = len(canonical(event)) + 512
        kind, ident = event.get("event_type"), event.get("incident_id")
        severity = event.get("most_severe")
        severe = type(severity) is int and severity <= SEVERE_SEVERITY
        closed = kind == "edge.incident.closed"
        recorded = (self.severities.pop if closed else self.severities.get)(ident, None)
        reserved = kind in RESERVED_CONTROL or severe and (
            kind != "edge.incident.updated" or recorded is not None and severity < recorded)
        if not reserved:
            required += self.severe_reserve
        size = self.current.stat().st_size
        if size + required + TRUNCATION_RESERVE > self.segment_bytes:
            if not self.truncated:
                marker = {"event_type": "edge.incident.truncated", "at": now,
                          "reason": "incident_segment_full"}
                if size + len(canonical(marker)) + 512 <= self.segment_bytes:
                    self._append(marker, sync=sync)
                    self.truncated = True
            raise SegmentFull("incident_segment_full")
        self._append(event, sync=sync)
        if not closed and ident is not None and type(severity) is int:
            self.severities[ident] = severity if recorded is None else min(recorded, severity)
            if len(self.severities) > MAX_OPEN:
                del self.severities[next(iter(self.severities))]
        self.retain()

    def sync(self):
        fd = self.open_segment(self.current, 0o640)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@dataclass(frozen=True)
class _QueuedObservation:
    record: EvidenceRecord
    ready_epoch: tuple[int, ...]
    route: str = "passive"
    acquisition_epoch: str | None = None


class _Arrival:
    """One accepted Edge connection, in accept order (#327)."""

    __slots__ = ("since", "received_at", "ready_epoch", "route", "acquisition_epoch",
                 "record", "done", "gating")

    def __init__(self, since, received_at, ready_epoch, route, acquisition_epoch):
        self.since, self.received_at = since, received_at
        self.ready_epoch = ready_epoch
        self.route, self.acquisition_epoch = route, acquisition_epoch
        self.record, self.done, self.gating = None, False, True


def _gateway_source_is_live(epoch: str) -> bool:
    from .gateway_source_proof import gateway_source_is_live

    return gateway_source_is_live(epoch)


class IntakeServer:
    """Accept independently of disk, bounded readers and a single ledger writer."""

    def __init__(
        self,
        *,
        path: Path,
        state: Path,
        status_path: Path,
        edge_uid: int,
        incident_root: Path | None = None,
        expected_gid=None,
        peer_uid=None,
        clock=time.time,
        max_connections=MAX_CONNECTIONS,
        queue_size=QUEUE_SIZE,
        read_deadline=READ_DEADLINE_S,
        monotonic=time.monotonic,
        reorder_wait=REORDER_WAIT_S,
        ui_status_path: Path | None = None,
        observation_reader=observation_state,
        gateway_uid: int | None = None,
        gateway_reader=None,
        gateway_source_reader=_gateway_source_is_live,
        decoy_contacts_path: Path | None = None,
    ):
        self.path, self.state, self.status_path = path, state, status_path
        # The read-only UI's byte-identical copy (ADR-0007); optional.
        self.ui_status = UiCopy(ui_status_path, name="az-edge-intaked")
        self.reorder_wait = reorder_wait
        self.monotonic = monotonic
        if gateway_uid is not None and (gateway_uid <= 0 or gateway_uid == edge_uid):
            raise ValueError("gateway and passive Edge identities must differ")
        self.edge_uid, self.expected_gid = edge_uid, expected_gid
        self.gateway_uid = gateway_uid
        self.incident_root = incident_root or state
        self.peer_uid = peer_uid or (lambda connection: peer_credentials(connection)[1])
        self.clock = clock
        self.max_connections, self.read_deadline = max_connections, read_deadline
        self.pending = queue.Queue(maxsize=queue_size)
        self.observation_reader = observation_reader
        self.gateway_reader = (gateway_reader if gateway_reader is not None
                               else lambda: observation_state("gateway"))
        self.gateway_source_reader = gateway_source_reader
        self.refused = Counter()
        self._last_observation_diagnostic: dict[str, float] = {}
        self.accepted = 0
        self.last_accepted_at = None
        # Tracked with or without stored evidence, so a full evidence day does
        # not make a live Edge look stopped.
        self.processed = 0
        self.last_processed_at = None
        self.tracker = IncidentTracker(clock)
        self.lock = threading.Lock()
        self.finished = threading.Event()
        self.storage_failed = False
        self.open_incidents = 0
        self.ledger_recovered = 0
        # Edge's latest forward counts, as Edge reported them; None until the
        # first report this run.
        self.edge_forward = None
        self.gateway_edge_forward = None
        self._gateway_forward_epoch = None
        # The decoy's contacts (ADR-0029 D6, Q12, Q13); None reads nothing.
        self.decoy_contacts_path = decoy_contacts_path
        self.decoy_ledger = None
        self.decoy_last = None
        self.decoy_contacts = 0
        self.decoy_last_at = None

    def _ready_state(self, route, expected=None, acquisition_epoch=None) -> ObservationState | None:
        try:
            reader = self.gateway_reader if route == "gateway" else self.observation_reader
            state = reader()
        except Exception:  # noqa: BLE001 - a failed check cannot admit input
            state = ObservationState("unavailable", "observation_watch_unavailable")
        if not state.available:
            reason = state.reason_code
        elif state.ready_epoch is None:
            reason = "observation_watch_unavailable"
        elif route == "gateway" and state.acquisition_epoch is None:
            reason = "observation_watch_unavailable"
        elif expected is not None and (state.ready_epoch != expected
                                        or state.acquisition_epoch != acquisition_epoch):
            reason = "observation_epoch_changed"
        else:
            if route != "gateway":
                return state
            try:
                if self.gateway_source_reader(state.acquisition_epoch) is True:
                    return state
            except Exception:  # noqa: BLE001 - source loss cannot admit records
                pass
            reason = "gateway_source_unavailable"
        self._refuse_observation(reason)
        return None

    def _refuse_observation(self, reason: str) -> None:
        # Journal the fixed control reason, not the queued event or epoch. Per
        # reason rate limiting bounds journal writes even under a producer flood.
        with self.lock:
            self.refused["observation_unavailable"] += 1
            now = self.monotonic()
            last = self._last_observation_diagnostic.get(reason)
            if last is not None and now - last < STATUS_INTERVAL_S:
                return
            self._last_observation_diagnostic[reason] = now
        try:
            print(f"az-edge-intaked: observation_unavailable ({reason})", file=sys.stderr)
        except OSError:
            # The refusal counter remains available even if journaling fails.
            pass

    def forward_stats(self, stats: ForwardStats, *, route="passive"):
        """Keep Edge's latest report; it is neither evidence nor an event."""
        with self.lock:
            gateway = route == "gateway"
            previous = self.gateway_edge_forward if gateway else self.edge_forward
            restarts = 0 if previous is None else previous["restarts"]
            # A new process start, or counts that went back, is an Edge
            # restart: its counts began again at zero.
            if previous is not None and (
                    (gateway and stats.acquisition.epoch != self._gateway_forward_epoch)
                    or stats.since != previous["since"]
                    or any(getattr(stats, k) < previous[k] for k in ("dropped", "failed", "sent"))):
                restarts += 1
            status = dict(stats.as_dict(), reported_at=self.clock(), restarts=restarts)
            if gateway:
                self.gateway_edge_forward = status
                self._gateway_forward_epoch = stats.acquisition.epoch
            else:
                self.edge_forward = status

    def refuse(self, code):
        with self.lock:
            self.refused[code] += 1

    def snapshot(self):
        with self.lock:
            return {
                "schema": STATUS_SCHEMA,
                "written_at": self.clock(),
                "last_accepted_at": self.last_accepted_at,
                "accepted": self.accepted,
                "processed": self.processed,
                "last_processed_at": self.last_processed_at,
                "refused": dict(self.refused),
                "open_incidents": self.open_incidents,
                "queue_drops": self.refused["queue_full"],
                "storage_failed": self.storage_failed,
                "ledger_recovered": self.ledger_recovered,
            } | ({} if self.decoy_ledger is None
                 else {"decoy_contacts": {"recorded": self.decoy_contacts,
                                          "last_contact_at": self.decoy_last_at}}) | ({} if self.edge_forward is None
                 else {"edge_forward": dict(self.edge_forward)}) | (
                     {} if self.gateway_edge_forward is None
                     else {"gateway_edge_forward": dict(self.gateway_edge_forward)})

    def _status(self):
        body = canonical(self.snapshot()) + b"\n"
        fd, name = tempfile.mkstemp(dir=self.status_path.parent, prefix=".status-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(body)
                os.fchmod(stream.fileno(), 0o644)
            os.replace(name, self.status_path)
        finally:
            if os.path.exists(name):
                os.unlink(name)
        # After the operator snapshot, the same bytes; never raises.
        self.ui_status.write(body)

    def _open_storage(self):
        store = EvidenceStore(self.state)
        store.prepare(self.clock())
        # Torn tails go to the intake's private state, never to the incident
        # leaf the explainer's group reads: they may hold addresses.
        quarantine = self.state / "incident-quarantine"
        ledger = (IncidentLedger(self.incident_root.parent, self.clock(),
                                 leaf=self.incident_root.name, quarantine=quarantine)
                  if self.incident_root != self.state
                  else IncidentLedger(self.state, self.clock(), quarantine=quarantine))
        with self.lock:
            self.ledger_recovered = ledger.recovered
        try:
            ledger.append(
                {"event_type": "edge.incident.reset", "at": self.clock(),
                 "reason": "intake_started"},
                self.clock(),
            )
        except SegmentFull as exc:
            self.refuse(exc.code)
        self.store, self.ledger = store, ledger
        self._future()
        self._open_decoy()

    def _open_decoy(self):
        """The decoy contacts' own ledger, and the newest contact it holds."""
        if self.decoy_contacts_path is None:
            return
        try:
            # No setgid bit: the unit has RestrictSUIDSGID=yes, so a mkdir that
            # asks for one is refused (pilot, 2026-12-13: decoy_ledger_failed),
            # and nothing but intake reads this private ledger.
            ledger = IncidentLedger(self.state, self.clock(), leaf=DECOY_LEAF,
                                    quarantine=self.state / "decoy-quarantine", mode=0o750)
        except Exception:  # noqa: BLE001 - the decoy's ledger never stops Edge's intake
            self.refuse("decoy_ledger_failed")
            return
        self.decoy_last = _newest_contact(ledger.directory)
        self.decoy_ledger = ledger

    def _decoy_poll(self):
        """Append each contact not yet recorded, in the decoy's order. Never raises."""
        if self.decoy_ledger is None:
            return
        from azazel_nexus.edge_loop_status import read_snapshot_or_reason

        value, why = read_snapshot_or_reason(self.decoy_contacts_path, decoy_intake.read_contacts,
                                             decoy_intake.MAX_BYTES)
        if value is None:
            if why != "snapshot_absent_or_refused" or self.decoy_contacts_path.exists():
                self.refuse("decoy_contacts_refused")
            return
        fresh = [c for c in value["contacts"]
                 if self.decoy_last is None or decoy_intake.contact_key(c["id"]) > self.decoy_last]
        try:
            if fresh and value["omitted"] and self.decoy_last is not None and not _follows(
                    self.decoy_last, decoy_intake.contact_key(fresh[0]["id"])):
                # More contacts came between two reads than the file holds.
                self.decoy_ledger.append({"event_type": decoy_intake.GAP_EVENT_TYPE, "at": self.clock(),
                                          "after": "%s:%d" % self.decoy_last,
                                          "before": fresh[0]["id"]}, self.clock())
            for contact in fresh:
                self.decoy_ledger.append({"event_type": decoy_intake.EVENT_TYPE, "at": self.clock(),
                                          "contact": dict(contact)}, self.clock())
                self.decoy_last = decoy_intake.contact_key(contact["id"])
                with self.lock:
                    self.decoy_contacts += 1
                    self.decoy_last_at = contact["at"]
        except SegmentFull as exc:
            self.refuse("decoy_" + exc.code)
        except Exception:  # noqa: BLE001 - the decoy's ledger never stops Edge's intake
            self.refuse("decoy_ledger_failed")
            self.decoy_ledger = None

    def _future(self):
        if self.store.future_segment or self.ledger.future_segment:
            with self.lock:
                self.refused["segment_from_future"] = 1

    def _transitions(self, transitions, *, batch=False):
        batch_time = self.clock() if batch else None
        for transition in transitions:
            event_type = "edge.incident." + transition.pop("transition")
            try:
                self.ledger.append(
                    dict(event_type=event_type, **transition),
                    batch_time if batch else self.clock(),
                    sync=not batch,
                )
            except SegmentFull as exc:
                self.refuse(exc.code)

    def _writer(self):
        next_status = 0
        next_decoy = 0
        if not hasattr(self, "store"):
            self._open_storage()
        while not self.finished.is_set() or not self.pending.empty():
            try:
                queued = self.pending.get(timeout=0.1)
            except queue.Empty:
                queued = None
            record = queued.record if queued is not None else None
            if queued is not None and self._ready_state(
                queued.route, queued.ready_epoch, queued.acquisition_epoch,
            ) is None:
                self.pending.task_done()
                queued = record = None
            if not self.storage_failed:
                try:
                    transitions = []
                    stored = True
                    if record is not None:
                        try:
                            self.store.append(record)
                        except SegmentFull as exc:
                            # A full evidence day must not hide new incidents
                            # (severity 1 included) for the rest of that day.
                            self.refuse(exc.code)
                            stored = False
                        transitions = self.tracker.add(record, evidence_stored=stored)
                        if not stored:
                            # While evidence is full the ledger alone takes the
                            # load: skip ordinary refreshes, keep openings,
                            # closings and severe updates.
                            transitions = [
                                t for t in transitions
                                if t["transition"] != "updated"
                                or t["most_severe"] <= SEVERE_SEVERITY
                            ]
                        with self.lock:
                            self.refused["incident_rate_limited"] = self.tracker.rate_limited
                    else:
                        transitions = self.tracker.tick()
                    self._transitions(transitions)
                    self._future()
                    with self.lock:
                        self.open_incidents = len(self.tracker.incidents)
                        if record is not None:
                            self.processed += 1
                            self.last_processed_at = record.received_at
                        if record is not None and stored:
                            self.accepted += 1
                            self.last_accepted_at = record.received_at
                except Exception:  # noqa: BLE001 - failures must not stop acceptance or expose input
                    # A broken writer stays closed for records until restart.
                    self.storage_failed = True
                    self.refuse("storage_failed")
            elif record is not None:
                self.refuse("storage_failed")
            if queued is not None:
                self.pending.task_done()
            if self.decoy_ledger is not None and time.monotonic() >= next_decoy:
                self._decoy_poll()
                next_decoy = time.monotonic() + DECOY_POLL_S
            if time.monotonic() >= next_status:
                try:
                    self._status()
                except Exception:  # noqa: BLE001 - failures must not stop acceptance or expose input
                    self.refuse("status_write_failed")
                next_status = time.monotonic() + STATUS_INTERVAL_S
        if not self.storage_failed:
            try:
                try:
                    closed_at = self.clock()
                    self._transitions([
                        self.tracker._close(key, "shutdown", closed_at)
                        for key in list(self.tracker.incidents)
                    ], batch=True)
                finally:
                    self.ledger.sync()
                with self.lock:
                    self.open_incidents = 0
            except Exception:  # noqa: BLE001 - expose only a fixed failure code
                self.storage_failed = True
                self.refuse("storage_failed")
        try:
            self._status()
        except Exception:  # noqa: BLE001 - status failure is separate from record storage
            self.refuse("status_write_failed")

    def serve(self, *, stop=lambda: False, ready=None):
        try:
            self._open_storage()
        except Exception as exc:  # noqa: BLE001 - fail before binding or READY
            self.storage_failed = True
            self.refuse("incident_ledger_torn" if isinstance(exc, IncidentLedgerTorn)
                        else "storage_failed")
            try:
                self._status()
            except Exception:  # noqa: BLE001 - expose only a fixed failure code
                self.refuse("status_write_failed")
            return 1
        previous_umask = os.umask(0o117)
        try:
            listener = bind_socket(
                self.path,
                mode=0o660,
                backlog=LISTEN_BACKLOG,
                expected_gid=self.expected_gid,
            )
        finally:
            os.umask(previous_umask)
        listener.setblocking(False)
        selector = selectors.DefaultSelector()
        clients = {}
        # Accepted Edge connections whose line is not yet queued, in accept
        # order, and the arrival of each registered reader (#327).
        order = deque()
        arrivals = {}
        worker = threading.Thread(target=self._writer, daemon=True)

        def enqueue(record):
            try:
                self.pending.put_nowait(record)
            except queue.Full:
                self.refuse("queue_full")

        def release(everything=False):
            """Queue finished lines in accept order, never waiting unbounded."""
            instant = time.monotonic()
            while order:
                arrival = order[0]
                if not arrival.done:
                    if not (everything or len(order) > REORDER_HELD
                            or instant >= arrival.since + self.reorder_wait):
                        return
                    # Unfinished past the wait: it stops holding later lines,
                    # and its own line is queued whenever it is read.
                    arrival.gating = False
                order.popleft()
                if arrival.done and arrival.record is not None:
                    enqueue(arrival.record)

        def finished(arrival):
            arrival.done = True
            if arrival.gating:
                release()
            elif arrival.record is not None:
                enqueue(arrival.record)

        def close(connection, code=None):
            if code:
                self.refuse(code)
            selector.unregister(connection)
            clients.pop(connection)
            connection.close()
            finished(arrivals.pop(connection))

        def receive(connection, buffer, arrival):
            """Read what is available; None while unfinished, else a code ("" = done).

            A parsed observation is left on `arrival`, to be queued in accept
            order; it carries the time its connection was accepted.
            """
            # Bounded rounds: an unfinished connection is read again on the
            # next select rather than holding the loop.
            for _ in range(RECV_ROUNDS):
                try:
                    data = connection.recv(MAX_LINE + 2 - len(buffer))
                except BlockingIOError:
                    return None
                except OSError:
                    return "read_error"
                buffer.extend(data)
                if len(buffer) > MAX_LINE + 1:
                    return "EDGE_TOO_LARGE"
                if b"\n" in buffer:
                    # Wait for EOF to refuse a second line as a whole.
                    if buffer.count(b"\n") != 1 or not buffer.endswith(b"\n"):
                        return "EDGE_SHAPE"
                    if not data:
                        try:
                            event = parse_edge_line(bytes(buffer[:-1]))
                            if self._ready_state(
                                arrival.route, arrival.ready_epoch, arrival.acquisition_epoch,
                            ) is None:
                                return ""
                            acquisition = event.acquisition
                            if arrival.route == "gateway":
                                if (acquisition is None or acquisition.route != "gateway"
                                        or acquisition.epoch != arrival.acquisition_epoch):
                                    return "acquisition_refused"
                            elif acquisition is not None:
                                return "acquisition_refused"
                            if type(event) is ForwardStats:
                                self.forward_stats(event, route=arrival.route)
                                return ""
                            arrival.record = _QueuedObservation(
                                EvidenceRecord.receive(event, lambda: arrival.received_at),
                                arrival.ready_epoch, arrival.route, arrival.acquisition_epoch,
                            )
                        except EdgeEventRefused as exc:
                            return exc.code
                        return ""
                elif not data:
                    return "EDGE_SHAPE"
            return None

        try:
            selector.register(listener, selectors.EVENT_READ)
            worker.start()
            if ready:
                ready()
            while not stop():
                for key, _ in selector.select(0.05):
                    connection = key.fileobj
                    if connection is listener:
                        # A finite batch lets deadlines run even during a flood.
                        inline = 0
                        for _ in range(LISTEN_BACKLOG):
                            try:
                                incoming, _ = listener.accept()
                            except BlockingIOError:
                                break
                            try:
                                uid = self.peer_uid(incoming)
                                route = ("passive" if uid == self.edge_uid else "gateway"
                                         if self.gateway_uid is not None and uid == self.gateway_uid
                                         else None)
                                if route is None:
                                    self.refuse("peer_refused")
                                    incoming.close()
                                    continue
                            except Exception:  # noqa: BLE001 - failures must not stop acceptance or expose input
                                self.refuse("peer_refused")
                                incoming.close()
                                continue
                            state = self._ready_state(route)
                            if state is None:
                                incoming.close()
                                continue
                            incoming.setblocking(False)
                            arrival = _Arrival(
                                time.monotonic(), self.clock(), state.ready_epoch,
                                route, state.acquisition_epoch,
                            )
                            # Edge sends each line on its own connection and closes
                            # at once; finishing complete ones here keeps a burst
                            # from exhausting reader slots before the next select.
                            buffer = bytearray()
                            code = None
                            # Past the inline budget a connection is read only
                            # when no reader slot is left: dropping one whose
                            # line has already arrived would turn a burst from
                            # Edge's forwarding thread into lost events. A full
                            # backlog is never left for Edge to wait on.
                            if inline < MAX_INLINE or len(clients) >= self.max_connections:
                                inline += 1
                                code = receive(incoming, buffer, arrival)
                            if code is not None:
                                if code:
                                    self.refuse(code)
                                incoming.close()
                                order.append(arrival)
                                finished(arrival)
                                continue
                            if len(clients) >= self.max_connections:
                                self.refuse("overloaded")
                                incoming.close()
                                continue
                            clients[incoming] = (
                                buffer,
                                time.monotonic() + self.read_deadline,
                            )
                            arrivals[incoming] = arrival
                            order.append(arrival)
                            selector.register(incoming, selectors.EVENT_READ)
                        continue
                    code = receive(connection, clients[connection][0], arrivals[connection])
                    if code is not None:
                        close(connection, code)
                for connection, (_, deadline) in list(clients.items()):
                    if time.monotonic() >= deadline:
                        close(connection, "read_deadline")
                release()
        finally:
            for connection in list(clients):
                close(connection)
            # Lines already read are queued, in accept order, before the
            # writer is told to finish.
            release(everything=True)
            selector.close()
            listener.close()
            self.path.unlink(missing_ok=True)
            self.finished.set()
            if worker.ident is not None:
                worker.join(WORKER_JOIN_S)
                if worker.is_alive():
                    self.storage_failed = True
                    self.refuse("storage_failed")
                    try:
                        self._status()
                    except Exception:  # noqa: BLE001 - expose only a fixed failure code
                        self.refuse("status_write_failed")
                    return 1
        return 0


def _newest_contact(directory):
    """The newest decoy contact a ledger holds, or None."""
    for path in sorted(directory.glob("????-??-??.jsonl"), reverse=True):
        newest = None
        for entry in AuditLedger(path, private=True, file_mode=0o640):
            if entry.event.get("event_type") == decoy_intake.EVENT_TYPE:
                newest = decoy_intake.contact_key(entry.event["contact"]["id"])
        if newest is not None:
            return newest
    return None


def _follows(previous, key):
    """Whether `key` is the line right after `previous`, or a new day's first."""
    return key == (previous[0], previous[1] + 1) or (key[0] > previous[0] and key[1] == 0)


def _serve(observation_reader):
    """Resolve installation-owned identity before opening the receive socket."""
    from .runtime_paths import (
        edge_intake_state_dir,
        incident_segments_dir,
        edge_intake_status_path,
        socket_path,
        ui_copy_path,
    )
    from .systemd_notify import runtime_ready_callback

    try:
        uid = pwd.getpwnam("azedge").pw_uid
        gid = grp.getgrnam("azedge").gr_gid
    except KeyError:
        raise SystemExit("edge intake account missing") from None
    try:
        gateway_uid = pwd.getpwnam("azedgegateway").pw_uid
    except KeyError:
        gateway_uid = None
    stopped = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stopped.set())
    server = IntakeServer(
        path=socket_path("edge-intake"),
        state=edge_intake_state_dir(),
        incident_root=incident_segments_dir(),
        status_path=edge_intake_status_path(),
        ui_status_path=ui_copy_path("edge_intake_status"),
        edge_uid=uid,
        expected_gid=gid,
        observation_reader=observation_reader,
        gateway_uid=gateway_uid,
        # The decoy's contacts (ADR-0029 D6, Q12), readable through the
        # unit's supplementary group; absent where the decoy is not installed.
        decoy_contacts_path=Path(decoy_intake.LEAF) / decoy_intake.NAME,
    )
    return server.serve(stop=stopped.is_set, ready=runtime_ready_callback())


def main(argv=None):
    if sys.argv[1:] if argv is None else argv:
        raise SystemExit("az-edge-intaked takes no arguments")
    return _serve(observation_state)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
