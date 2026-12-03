"""Read the observation watch's protected, boot-bound status."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import pwd
import stat
import struct

from .boot_id import BootIdRefused, read_current_boot_id
from .bootstrap_deadline import read_boottime_ns
from .grant_marker import inspect_grant_marker
from .operator_trust import ApprovalRefused

STATUS_SCHEMA = "azazel-nexus/observation-status/1"
STATUS_PATH = Path("/run/azazel-observation/status.json")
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


@dataclass(frozen=True)
class ObservationState:
    status: str
    reason_code: str
    ready_epoch: tuple[int, int, int, int, int] | None = None
    valid_for_ms: int | None = None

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
def _status_directory():
    account = pwd.getpwnam("azobserve")
    if account.pw_uid == 0:
        raise ValueError("observation writer ownership refused")
    path = STATUS_PATH.parent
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


def _read_document() -> dict:
    with _status_directory() as (directory, account):
        with _protected_file(directory, STATUS_PATH.name, account) as stream:
            raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("observation status exceeds size limit")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)


def _watch_is_live(pid: int, started_ticks: int) -> bool:
    with _status_directory() as (directory, account):
        with _protected_file(directory, "started", account) as stream:
            if stream.read(128) != f"{pid} {started_ticks}\n".encode("ascii"):
                return False
            # Ask the kernel which process holds the opposing POSIX write
            # lock. Read-only observers cannot impersonate the watcher.
            def lock_owner(offset):
                query = _RECORD_LOCK.pack(fcntl.F_RDLCK, os.SEEK_SET, offset, 1, 0)
                answer = fcntl.fcntl(stream.fileno(), fcntl.F_GETLK, query)
                lock_type, _, _, _, owner_pid = _RECORD_LOCK.unpack(answer)
                return lock_type, owner_pid

            return (lock_owner(0) == (fcntl.F_WRLCK, pid)
                    and lock_owner(1)[0] == fcntl.F_UNLCK)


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


def observation_state() -> ObservationState:
    """Return only the status and fixed reason that an operator may see."""
    try:
        document = _read_document()
        if (type(document) is not dict or set(document) != _FIELDS
                or document["schema"] != STATUS_SCHEMA
                or document["boot_id"] != read_current_boot_id()):
            return _UNAVAILABLE
        state, reason = document["state"], document["reason"]
        if type(state) is not str or type(reason) is not str or reason not in _REASONS.get(state, ()):
            return _UNAVAILABLE
        observed, marker = document["observed_boottime_ns"], document["grant_marker"]
        watch_pid, watch_ticks = document["watch_pid"], document["watch_started_ticks"]
        now = read_boottime_ns()
        if type(observed) is not int or not 0 <= observed <= now:
            return _UNAVAILABLE
        if state != "ready":
            if marker is not None or watch_pid is not None or watch_ticks is not None:
                return _UNAVAILABLE
            return ObservationState(state, reason)
        if (type(marker) is not list or len(marker) != 3
                or any(type(part) is not int or part < 0 for part in marker)):
            return _UNAVAILABLE
        if now - observed > MAX_READY_AGE_NS:
            return ObservationState("unavailable", "observation_status_stale")
        marker_identity = tuple(marker)
        if marker_identity != _edge_grant_marker():
            return ObservationState("unavailable", "observation_grant_changed")
        if (type(watch_pid) is not int or type(watch_ticks) is not int
                or watch_pid < 1 or watch_ticks < 1 or not _watch_is_live(watch_pid, watch_ticks)):
            return _UNAVAILABLE
        remaining = MAX_READY_AGE_NS - (read_boottime_ns() - observed)
        if remaining < 0:
            return ObservationState("unavailable", "observation_status_stale")
        return ObservationState(
            state, reason, (watch_pid, watch_ticks, *marker_identity), remaining // 1_000_000
        )
    except (ApprovalRefused, BootIdRefused, KeyError, OSError, ValueError, RecursionError):
        return _UNAVAILABLE


def public_section(state: ObservationState) -> dict:
    return {"available": state.available, "status": state.status, "reason_code": state.reason_code}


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
