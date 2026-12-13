"""Counts of the decoy's records for status (ADR-0029 D6). Read only.

The decoy (`az-decoy`, account `azlure`) writes one JSON line per
connection, `azazel-nexus/decoy-record/v1`, in a daily segment
`YYYY-MM-DD.jsonl` under `/var/lib/azazel/decoy-records` (`azlure`, 2750).
This module reads the segments that can hold the last 24 hours and returns
counts only: how many connections, per service and per outcome, how many
came through Edge's redirect, how many login attempts, and the newest time.

It never returns a username, a password length or a single record: the
owner decided on 2026-12-13 that usernames are not shown on any screen.

The UI cannot read the records directory (`azlure`, 2750). The decoy itself
writes the same counts, and nothing else, as the UI's copy
(`ui_copy_body`, owner decision 2026-12-13), in the UI read leaf
`decoy-records` (`azlure:azui`, 2750); `read_ui_copy` reads it strictly.
It never opens an incident, never writes, and never tells Edge anything
(ADR-0029 D2, D6). A segment that is a link, too large, or not readable is
refused whole; a line that is not a well-formed record is counted as
rejected and never used.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

__all__ = ["RECORD_SCHEMA", "RECORDS_DIRECTORY", "WINDOW_S", "NOT_SHOWN", "UI_COPY_SCHEMA", "UI_COPY_BYTES",
           "UI_COPY_INTERVAL_S", "UI_COPY_STALE_S", "UI_COPY_LEAF", "records_directory", "ui_copy_path",
           "summarize", "ui_copy_body", "read_ui_copy"]

RECORD_SCHEMA = "azazel-nexus/decoy-record/v1"
#: Same path as `azazel_nexus_runtime.decoy_contract.RECORDS_DIRECTORY` (a test pins it).
RECORDS_DIRECTORY = "/var/lib/azazel/decoy-records"
WINDOW_S = 24 * 3600
#: The decoy's own cap on a segment (`decoy.SEGMENT_LIMIT`).
SEGMENT_LIMIT = 16 * 1024 * 1024
SERVICES = ("ssh", "http")
OUTCOMES = ("closed", "handshake_dropped", "handshake_failed", "login_refused", "oversize",
            "rate_limited", "timeout")
#: Fields the decoy records that status never carries.
NOT_SHOWN = ("username", "password_len", "attempts")
#: The UI's copy of the counts, written by the decoy (owner decision 2026-12-13).
UI_COPY_SCHEMA = "azazel-nexus/decoy-records-ui/v1"
UI_COPY_LEAF = "/var/lib/azazel/run/ui-read/decoy-records"
UI_COPY_NAME = "status.json"
UI_COPY_BYTES = 4096
UI_COPY_INTERVAL_S = 60
#: Three missed writes: the copy is stale, never shown as current.
UI_COPY_STALE_S = 3 * UI_COPY_INTERVAL_S
_COPY_STATUS = {"observed": None,
                "not_readable": ("records_directory_not_readable", "records_directory_not_a_directory",
                                 "segment_not_readable"),
                "absent": ("records_directory_absent",)}
_COUNT_KEYS = ("segments_read", "contacts", "redirected_contacts", "login_attempts", "rejected_lines")
_AT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def records_directory() -> Path:
    """The records directory, under `AZAZEL_ROOT` when a test sets it."""
    return Path(os.environ.get("AZAZEL_ROOT", "/")) / RECORDS_DIRECTORY.lstrip("/")


def ui_copy_path() -> Path:
    """The UI's copy, under `AZAZEL_ROOT` when a test sets it."""
    return Path(os.environ.get("AZAZEL_ROOT", "/")) / UI_COPY_LEAF.lstrip("/") / UI_COPY_NAME


def _int(value, low: int = 0, high: int = 65535) -> bool:
    return type(value) is int and low <= value <= high


def _record_time(record) -> Optional[datetime]:
    """The record's time if the record is well formed, else None."""
    if not isinstance(record, dict) or record.get("schema") != RECORD_SCHEMA:
        return None
    if record.get("service") not in SERVICES or record.get("outcome") not in OUTCOMES:
        return None
    if not _int(record.get("port")) or ("redirected_from_port" in record and not _int(record["redirected_from_port"])):
        return None
    at = record.get("at")
    if not isinstance(at, str) or not _AT.fullmatch(at):
        return None
    try:
        return datetime.strptime(at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _segment_bytes(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if info.st_size > SEGMENT_LIMIT:
            raise OSError(errno.EFBIG, "segment too large")
        chunks, left = [], SEGMENT_LIMIT + 1
        while left > 0:
            chunk = os.read(fd, min(left, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        data = b"".join(chunks)
        if len(data) > SEGMENT_LIMIT:
            raise OSError(errno.EFBIG, "segment too large")
        return data
    finally:
        os.close(fd)


def _attempts(record) -> int:
    if record["service"] == "ssh":
        attempts = record.get("attempts")
        if isinstance(attempts, list):
            return len(attempts)
        return 1 if record.get("username") is not None else 0
    return 1 if record.get("outcome") == "login_refused" else 0


def summarize(now: Optional[float], directory: Optional[Path] = None) -> dict:
    """Counts over the last `WINDOW_S` seconds before `now`, for the status section."""

    base = {"window_s": WINDOW_S, "authority": "none",
            "source": {"kind": "records_at_read", "schema": RECORD_SCHEMA, "not_shown": list(NOT_SHOWN)}}
    if now is None:
        return {**base, "status": "unknown", "reason_code": "clock_unknown"}
    directory = records_directory() if directory is None else Path(directory)
    try:
        info = os.lstat(directory)
    except FileNotFoundError:
        return {**base, "status": "absent", "reason_code": "records_directory_absent"}
    except OSError:
        return {**base, "status": "not_readable", "reason_code": "records_directory_not_readable"}
    if not stat.S_ISDIR(info.st_mode):
        return {**base, "status": "not_readable", "reason_code": "records_directory_not_a_directory"}

    end = datetime.fromtimestamp(now, timezone.utc)
    start = end - timedelta(seconds=WINDOW_S)
    days = sorted({start.date(), end.date()})
    contacts = redirected = attempts = rejected = 0
    by_service = {name: 0 for name in SERVICES}
    by_outcome = {name: 0 for name in OUTCOMES}
    newest: Optional[datetime] = None
    segments_read = 0
    for day in days:
        path = directory / f"{day.isoformat()}.jsonl"
        try:
            data = _segment_bytes(path)
        except FileNotFoundError:
            continue
        except OSError:
            return {**base, "status": "not_readable", "reason_code": "segment_not_readable"}
        segments_read += 1
        for line in data.splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                rejected += 1
                continue
            at = _record_time(record)
            if at is None:
                rejected += 1
                continue
            if not (start < at <= end):
                continue
            contacts += 1
            by_service[record["service"]] += 1
            by_outcome[record["outcome"]] += 1
            if "redirected_from_port" in record:
                redirected += 1
            attempts += _attempts(record)
            newest = at if newest is None or at > newest else newest
    return {**base, "status": "observed", "reason_code": None,
            "segments_read": segments_read, "contacts": contacts, "redirected_contacts": redirected,
            "login_attempts": attempts, "by_service": by_service, "by_outcome": by_outcome,
            "rejected_lines": rejected,
            "last_contact_at": newest.strftime("%Y-%m-%dT%H:%M:%SZ") if newest else None}


def ui_copy_body(now: float, directory: Optional[Path] = None) -> bytes:
    """The UI's copy: `summarize` with its time, counts only. For the decoy to write."""

    summary = summarize(now, directory)
    body = {"schema": UI_COPY_SCHEMA, "written_at": int(now), "status": summary["status"],
            "reason_code": summary["reason_code"], "window_s": WINDOW_S}
    if summary["status"] == "observed":
        body.update({k: summary[k] for k in (*_COUNT_KEYS, "by_service", "by_outcome", "last_contact_at")})
    return json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def read_ui_copy(raw) -> Optional[dict]:
    """Strictly read the UI's copy; `None` outside its shape.

    Refuses another schema, an oversized body, any key the decoy does not
    write, a status or reason outside the closed words, and a count, a
    service or an outcome that is not one of the decoy's.
    """
    try:
        if type(raw) is not bytes or len(raw) > UI_COPY_BYTES:
            raise ValueError("size")
        value = json.loads(raw.decode("ascii"))
        if type(value) is not dict or value.get("schema") != UI_COPY_SCHEMA:
            raise ValueError("schema")
        status, reason = value.get("status"), value.get("reason_code")
        if status not in _COPY_STATUS:
            raise ValueError("status")
        base = {"schema", "written_at", "status", "reason_code", "window_s"}
        if status == "observed":
            keys = base | set(_COUNT_KEYS) | {"by_service", "by_outcome", "last_contact_at"}
            if reason is not None:
                raise ValueError("reason")
        else:
            keys = base
            if reason not in _COPY_STATUS[status]:
                raise ValueError("reason")
        if set(value) != keys or value["window_s"] != WINDOW_S or not _int(value["written_at"], 0, 2**53):
            raise ValueError("keys")
        if status == "observed":
            if not all(_int(value[k], 0, 2**53) for k in _COUNT_KEYS):
                raise ValueError("counts")
            for name, words in (("by_service", SERVICES), ("by_outcome", OUTCOMES)):
                table = value[name]
                if type(table) is not dict or set(table) != set(words) or not all(
                        _int(n, 0, 2**53) for n in table.values()):
                    raise ValueError(name)
            last = value["last_contact_at"]
            if last is not None and (type(last) is not str or not _AT.fullmatch(last)):
                raise ValueError("last_contact_at")
        return value
    except (ValueError, UnicodeDecodeError, TypeError):
        return None
