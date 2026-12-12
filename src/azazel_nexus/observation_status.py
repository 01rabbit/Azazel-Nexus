"""Read the observation watch's protected, boot-bound status."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import stat
import struct

from .boot_id import BootIdRefused, read_current_boot_id
from .bootstrap_deadline import read_boottime_ns
from .grant_marker import inspect_grant_marker
from .operator_trust import ApprovalRefused

STATUS_SCHEMA = "azazel-nexus/observation-status/1"
STATUS_PATH = Path("/run/azazel-observation/status.json")
#: /3 adds ``protected_ethernet`` (ADR-0026); /2, an earlier watcher's, is
#: still read and reports that field as unknown.
GATEWAY_STATUS_SCHEMA = "azazel-nexus/observation-status/3"
GATEWAY_STATUS_SCHEMAS = frozenset({"azazel-nexus/observation-status/2", GATEWAY_STATUS_SCHEMA})
PROTECTED_ETHERNET = frozenset({"signed", "none_signed"})
GATEWAY_STATUS_PATH = Path("/run/azazel-gateway-observation/status.json")
MAX_READY_AGE_NS = 2_000_000_000
MAX_READY_AGE_MS = MAX_READY_AGE_NS // 1_000_000
_FIELDS = {
    "schema", "state", "reason", "boot_id", "observed_boottime_ns",
    "grant_marker", "watch_pid", "watch_started_ticks",
}
_REASONS = {
    "ready": frozenset({"unique_signed_observation_match"}),
    "commissioning_required": frozenset({"observation_identity_changed", "observation_not_commissioned"}),
    "unavailable": frozenset({"observation_watch_unavailable"}),
}
_FALLBACK_REASONS = frozenset({"observation_status_stale", "observation_grant_changed"})
REASON_CODES = _FALLBACK_REASONS.union(*_REASONS.values())
_OPEN = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
_MAX_BYTES = 1024
_RUN_OWNER = 0
# Linux LP64 struct flock: two shorts, two off_t fields and the owning pid_t.
_RECORD_LOCK = struct.Struct("@hhqqi0q")
_EPOCH = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII)


def is_acquisition_epoch(value) -> bool:
    return type(value) is str and _EPOCH.fullmatch(value) is not None


@dataclass(frozen=True)
class ObservationState:
    status: str
    reason_code: str
    ready_epoch: tuple[int, int, int, int, int] | None = None
    valid_for_ms: int | None = None
    acquisition_epoch: str | None = None
    #: Gateway only: "signed" or "none_signed" from a ready watcher's signed
    #: topology (ADR-0026); None when not ready or not reported.
    protected_ethernet: str | None = None

    @property
    def available(self) -> bool:
        return self.status == "ready"


_UNAVAILABLE = ObservationState("unavailable", "observation_watch_unavailable")


def _unique_fields(pairs):
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("duplicate status fields")
    return document


def _file_stamp(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns


@contextmanager
def _status_directory(path=None, owner="azobserve"):
    account = pwd.getpwnam(owner)
    if account.pw_uid == 0:
        raise ValueError("observation writer ownership refused")
    path = (STATUS_PATH if path is None else path).parent
    run = os.open(path.parent, _OPEN | os.O_DIRECTORY)
    try:
        info = os.fstat(run)
        if info.st_uid != _RUN_OWNER or info.st_mode & 0o022:
            raise ValueError("unsafe observation runtime parent")
        directory = os.open(path.name, _OPEN | os.O_DIRECTORY, dir_fd=run)
        try:
            info = os.fstat(directory)
            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
                account.pw_uid, account.pw_gid, 0o755
            ):
                raise ValueError("unsafe observation status directory")
            yield directory, account
            current = os.stat(path.name, dir_fd=run, follow_symlinks=False)
            if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                raise ValueError("observation status directory replaced")
        finally:
            os.close(directory)
    finally:
        os.close(run)


@contextmanager
def _protected_file(directory, name, account):
    fd = os.open(name, _OPEN | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)) != (
                    account.pw_uid, account.pw_gid, 0o644
                )):
            raise ValueError("unsafe observation status file")
        yield stream
        if _file_stamp(before) != _file_stamp(
            os.stat(name, dir_fd=directory, follow_symlinks=False)
        ):
            raise ValueError("observation status file changed while reading")


def _read_document(path=None, owner="azobserve") -> dict:
    with _status_directory(path, owner) as (directory, account):
        with _protected_file(directory, (STATUS_PATH if path is None else path).name, account) as stream:
            raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("observation status exceeds size limit")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)


def _watch_is_live(pid: int, started_ticks: int, path=None, owner="azobserve") -> bool:
    with _status_directory(path, owner) as (directory, account):
        with _protected_file(directory, "started", account) as stream:
            if stream.read(128) != f"{pid} {started_ticks}\n".encode("ascii"):
                return False
            return (record_lock_owner(stream.fileno(), 0) == (fcntl.F_WRLCK, pid)
                    and record_lock_owner(stream.fileno(), 1)[0] == fcntl.F_UNLCK)


def record_lock_owner(fd: int, offset: int) -> tuple[int, int]:
    """Report the Linux lock opposing a one-byte read lock without taking it."""
    query = _RECORD_LOCK.pack(fcntl.F_RDLCK, os.SEEK_SET, offset, 1, 0)
    reply = fcntl.fcntl(fd, fcntl.F_GETLK, query)
    lock_type, _, _, _, owner = _RECORD_LOCK.unpack(reply)
    return lock_type, owner


def _edge_grant_marker():
    return inspect_grant_marker("azazel-edge-core.service")


def process_start_ticks(pid: int) -> int | None:
    """Read the start-time identity of a live Linux process."""
    if type(pid) is not int or pid < 1:
        return None
    try:
        fd = os.open(f"/proc/{pid}/stat", _OPEN | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(4097)
        prefix, separator, tail = raw.rpartition(b")")
        if len(raw) > 4096 or not separator or not prefix.startswith(f"{pid} (".encode("ascii")):
            return None
        fields = tail.split()
        if fields[0] in (b"Z", b"X", b"x", b"T", b"t"):
            return None
        ticks = int(fields[19])
        return ticks if ticks > 0 else None
    except (OSError, ValueError, IndexError):
        return None


def observation_state(route: str = "passive") -> ObservationState:
    """Resolve the selected route's boot-bound observation authorization."""
    if route not in {"passive", "gateway"}:
        return _UNAVAILABLE
    gateway = route == "gateway"
    try:
        document = _read_document(GATEWAY_STATUS_PATH, "azgatewaywatch") if gateway else _read_document()
        if type(document) is not dict:
            return _UNAVAILABLE
        if gateway:
            current = document.get("schema") == GATEWAY_STATUS_SCHEMA
            fields = _FIELDS | {"acquisition_epoch"} | ({"protected_ethernet"} if current else set())
            schemas = GATEWAY_STATUS_SCHEMAS
        else:
            fields, schemas = _FIELDS, {STATUS_SCHEMA}
        if (set(document) != fields or document["schema"] not in schemas
                or document["boot_id"] != read_current_boot_id()):
            return _UNAVAILABLE
        protected_ethernet = document.get("protected_ethernet")
        state, reason = document["state"], document["reason"]
        if type(state) is not str or type(reason) is not str or reason not in _REASONS.get(state, ()):
            return _UNAVAILABLE
        observed, marker = document["observed_boottime_ns"], document["grant_marker"]
        watch_pid, watch_ticks = document["watch_pid"], document["watch_started_ticks"]
        acquisition_epoch = document.get("acquisition_epoch")
        now = read_boottime_ns()
        if type(observed) is not int or not 0 <= observed <= now:
            return _UNAVAILABLE
        if state != "ready":
            if (marker is not None or watch_pid is not None or watch_ticks is not None
                    or acquisition_epoch is not None or protected_ethernet is not None):
                return _UNAVAILABLE
            return ObservationState(state, reason)
        if gateway and not is_acquisition_epoch(acquisition_epoch):
            return _UNAVAILABLE
        if "protected_ethernet" in document and protected_ethernet not in PROTECTED_ETHERNET:
            return _UNAVAILABLE
        if (type(marker) is not list or len(marker) != 3
                or any(type(part) is not int or part < 0 for part in marker)):
            return _UNAVAILABLE
        if now - observed > MAX_READY_AGE_NS:
            return ObservationState("unavailable", "observation_status_stale")
        marker_identity = tuple(marker)
        live_marker = (inspect_grant_marker("azazel-edge-gateway.service") if gateway
                       else _edge_grant_marker())
        if marker_identity != live_marker:
            return ObservationState("unavailable", "observation_grant_changed")
        if (type(watch_pid) is not int or type(watch_ticks) is not int
                or watch_pid < 1 or watch_ticks < 1):
            return _UNAVAILABLE
        live = (_watch_is_live(watch_pid, watch_ticks, GATEWAY_STATUS_PATH, "azgatewaywatch")
                if gateway else _watch_is_live(watch_pid, watch_ticks))
        if not live:
            return _UNAVAILABLE
        remaining = MAX_READY_AGE_NS - (read_boottime_ns() - observed)
        if remaining < 0:
            return ObservationState("unavailable", "observation_status_stale")
        return ObservationState(
            state, reason, (watch_pid, watch_ticks, *marker_identity), remaining // 1_000_000,
            acquisition_epoch, protected_ethernet
        )
    except (ApprovalRefused, BootIdRefused, KeyError, OSError, ValueError, RecursionError):
        return _UNAVAILABLE


def public_section(state: ObservationState) -> dict:
    return {"available": state.available, "status": state.status, "reason_code": state.reason_code}


def read_protected_ethernet(raw) -> str | None:
    """The gateway section's signed protected Ethernet word, or None (ADR-0026)."""
    if type(raw) is not dict or raw.get("available") is not True:
        return None
    value = raw.get("protected_ethernet")
    return value if type(value) is str and value in PROTECTED_ETHERNET else None


def read_public_section(raw) -> dict | None:
    """Validate the public status projection again at the UI boundary."""
    if type(raw) is not dict:
        return None
    status, reason = raw.get("status"), raw.get("reason_code")
    if type(status) is not str or type(reason) is not str:
        return None
    if reason not in _REASONS.get(status, ()) and not (
        status == "unavailable" and reason in _FALLBACK_REASONS
    ):
        return None
    state = ObservationState(status, reason)
    if raw.get("available") is not state.available:
        return None
    return public_section(state)
