"""The decoy's contacts for the intake, without usernames (ADR-0029 D6, Q12, Q13).

The decoy (`az-decoy`, `azlure`) can open no socket (D3), so it hands its
contacts to the intake as a file: `contacts_body` builds, from its own
records, the newest contacts of the last 24 hours, and the decoy writes them
to `/var/lib/azazel/run/decoy-handoff/contacts.json` (`azlure:azlure-intake`,
2750, file 0640). `az-edge-intaked` carries `azlure-intake` as a
supplementary group, reads the file with `read_contacts` and appends each
contact it has not seen to its own `decoy-contacts` ledger, as the record
class `decoy.contact`. Nexus opens no incident from them.

Owner decision 2026-12-13 (Q13): neither the file nor the intake ledger
carries a username or a password. A contact is its id, time, service, decoy
port, outcome, whether it came through Edge's redirect, and the length of
each password tried. Usernames stay only in the decoy's own 30-day records.
`read_contacts` refuses any key outside that shape, and refuses outright any
key that names a user, a login or a password.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from .decoy_records import OUTCOMES, RECORD_SCHEMA, SERVICES, _record_time, _segment_bytes

__all__ = ["SCHEMA", "LEAF", "NAME", "GROUP", "MAX_CONTACTS", "MAX_BYTES", "INTERVAL_S", "EVENT_TYPE",
           "GAP_EVENT_TYPE", "leaf_path", "contacts_body", "read_contacts", "contact_key"]

SCHEMA = "azazel-nexus/decoy-handoff/v1"
LEAF = "/var/lib/azazel/run/decoy-handoff"
NAME = "contacts.json"
#: The read-only group of the leaf; only the intake unit carries it.
GROUP = "azlure-intake"
#: The newest contacts the file holds. The intake reads it every
#: `INTERVAL_S` / 4 seconds, so only more than this many contacts between
#: two reads are lost, and the intake records that as a gap.
MAX_CONTACTS = 512
MAX_BYTES = 192 * 1024
INTERVAL_S = 60
MAX_TRIES = 6
MAX_PASSWORD_LEN = 4096
EVENT_TYPE = "decoy.contact"
GAP_EVENT_TYPE = "decoy.contact.gap"
WINDOW_S = 24 * 3600
CONTACT_KEYS = frozenset({"id", "at", "service", "port", "outcome", "redirected", "password_lens"})
_ID = re.compile(r"(\d{4}-\d{2}-\d{2}):(\d{1,7})", re.ASCII)
_AT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", re.ASCII)
#: A key that names one of these is refused even if a later shape allowed it.
_FORBIDDEN = re.compile(r"user|login|account|pass(?!word_lens$)|secret|cred", re.IGNORECASE)


def leaf_path() -> Path:
    """The intake's file, under `AZAZEL_ROOT` when a test sets it."""
    return Path(os.environ.get("AZAZEL_ROOT", "/")) / LEAF.lstrip("/") / NAME


def contact_key(contact_id: str) -> tuple[str, int]:
    match = _ID.fullmatch(contact_id)
    if match is None:
        raise ValueError("id")
    return match.group(1), int(match.group(2))


def _lens(record) -> list:
    attempts = record.get("attempts")
    if isinstance(attempts, list):
        lens = [a.get("password_len") for a in attempts if isinstance(a, dict)]
    else:
        lens = [record.get("password_len")]
    return [n for n in lens if type(n) is int and 0 <= n <= MAX_PASSWORD_LEN][:MAX_TRIES]


def contacts_body(now: float, directory: Path) -> bytes:
    """For the decoy: its newest contacts of the last 24 hours, without usernames."""

    end = datetime.fromtimestamp(now, timezone.utc)
    start = end - timedelta(seconds=WINDOW_S)
    contacts, seen = [], 0
    for day in sorted({start.date(), end.date()}):
        path = Path(directory) / f"{day.isoformat()}.jsonl"
        try:
            data = _segment_bytes(path)
        except FileNotFoundError:
            continue
        for number, line in enumerate(data.split(b"\n")):
            if not line.strip():
                continue
            try:
                record = json.loads(line.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                continue
            at = _record_time(record)
            if at is None or not (start < at <= end):
                continue
            seen += 1
            contacts.append({
                "id": f"{day.isoformat()}:{number}", "at": record["at"], "service": record["service"],
                "port": record["port"], "outcome": record["outcome"],
                "redirected": "redirected_from_port" in record, "password_lens": _lens(record)})
    kept = contacts[-MAX_CONTACTS:]
    body = {"schema": SCHEMA, "written_at": int(now), "source_schema": RECORD_SCHEMA,
            "omitted": seen - len(kept), "contacts": kept}
    return json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def _int(value, high) -> bool:
    return type(value) is int and 0 <= value <= high


def _check_keys(keys) -> None:
    if any(_FORBIDDEN.search(key) for key in keys):
        raise ValueError("a username or password field")


def read_contacts(raw) -> Optional[dict]:
    """Strictly read the decoy's file for the intake; `None` outside its shape."""
    try:
        if type(raw) is not bytes or len(raw) > MAX_BYTES:
            raise ValueError("size")
        value = json.loads(raw.decode("ascii"))
        if type(value) is not dict:
            raise ValueError("shape")
        _check_keys(value)
        if (set(value) != {"schema", "written_at", "source_schema", "omitted", "contacts"}
                or value["schema"] != SCHEMA or value["source_schema"] != RECORD_SCHEMA
                or not _int(value["written_at"], 2**53) or not _int(value["omitted"], 2**31)):
            raise ValueError("keys")
        contacts = value["contacts"]
        if type(contacts) is not list or len(contacts) > MAX_CONTACTS:
            raise ValueError("contacts")
        previous = None
        for contact in contacts:
            if type(contact) is not dict:
                raise ValueError("contact")
            _check_keys(contact)
            if set(contact) != CONTACT_KEYS:
                raise ValueError("contact keys")
            key = contact_key(contact["id"]) if type(contact["id"]) is str else None
            if key is None or (previous is not None and key <= previous):
                raise ValueError("order")
            previous = key
            lens = contact["password_lens"]
            if (type(contact["at"]) is not str or not _AT.fullmatch(contact["at"])
                    or contact["service"] not in SERVICES or contact["outcome"] not in OUTCOMES
                    or not _int(contact["port"], 65535) or type(contact["redirected"]) is not bool
                    or type(lens) is not list or len(lens) > MAX_TRIES
                    or not all(_int(n, MAX_PASSWORD_LEN) for n in lens)):
                raise ValueError("contact values")
        return value
    except (ValueError, UnicodeDecodeError, TypeError):
        return None


