"""This boot's activation pass, summarized for operators (ADR-0027).

The activation ledger (`/var/lib/azazel/state/activation.jsonl`, root only)
is the record of every pass. After a pass has appended its
`activation.inputs_incomplete` record, the controller also writes a copy of
the decision for reading: `/run/azazel-activation/last-pass`, root-owned
`0644`, one link, beside the grant markers. It holds fixed labels only:

- the boot id, when the pass ran, the generation;
- the units the pass granted (the markers it wrote), and each unit it
  withheld with its reason label (the ledger reason up to the colon);
- the producers that were missing, and the node health checks whose
  finding was not `ok` (`None` when the pass had no health findings);
- the sequence number of the ledger record, so the copy can be checked
  against the record.

No digest, path, account, key id, free text or exception text is in it.
`az-units-observe` reads it with `inspect_pass_summary` and carries it into
the units snapshot; status and the UI show it as observed. Nothing here
decides, retries or changes anything.

The writer and the reader share `build_summary` and `check_summary`, so the
controller cannot put a shape on disk that the observer would refuse.
Standard library only: the controller imports it on its narrowing path.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
from typing import Iterable, Mapping, Optional

from .grant_marker import (
    GrantMarkerRefused,
    check_marker_unit,
    open_marker_parent,
)

__all__ = [
    "PASS_SUMMARY_FILE",
    "PASS_SUMMARY_LIMIT",
    "PASS_SUMMARY_SCHEMA",
    "PassSummaryRefused",
    "build_summary",
    "check_summary",
    "encode_summary",
    "inspect_pass_summary",
    "observe_pass_summary",
    "check_observation",
    "current_boot_id",
    "PASS_OBSERVATIONS",
    "reason_label",
]

PASS_SUMMARY_SCHEMA = "azazel-nexus/activation-pass/v1"
#: The file's name under `/run/azazel-activation/`.
PASS_SUMMARY_FILE = "last-pass"
PASS_SUMMARY_LIMIT = 8192
_KEYS = ("schema", "boot_id", "occurred_at", "generation", "granted", "withheld",
         "missing_producers", "failed_health_checks", "ledger_sequence")
_WITHHELD_KEYS = ("unit", "reason")
_LABEL = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
_OCCURRED_AT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z\Z")
_MAX_UNITS = 32
_MAX_LABELS = 64


class PassSummaryRefused(ValueError):
    """A summary outside the closed shape; never shown."""


def reason_label(reason) -> str:
    """The ledger reason up to its colon, if that is a fixed label."""

    label = str(reason).split(":", 1)[0].strip()
    return label if _LABEL.fullmatch(label) else "unlabelled"


def _labels(values, name: str) -> list:
    if type(values) is not list or len(values) > _MAX_LABELS:
        raise PassSummaryRefused(name)
    if any(type(v) is not str or not _LABEL.fullmatch(v) for v in values):
        raise PassSummaryRefused(name)
    if values != sorted(set(values)):
        raise PassSummaryRefused(name)
    return values


def _unit(name) -> str:
    try:
        return check_marker_unit(name)
    except GrantMarkerRefused:
        raise PassSummaryRefused("unit") from None


def check_summary(value) -> dict:
    """`value` if it is exactly the closed shape; `PassSummaryRefused` otherwise."""

    # Key order is not part of the shape: the snapshot writer sorts keys.
    if type(value) is not dict or set(value) != set(_KEYS):
        raise PassSummaryRefused("keys")
    if value["schema"] != PASS_SUMMARY_SCHEMA:
        raise PassSummaryRefused("schema")
    if type(value["boot_id"]) is not str or not _BOOT_ID.fullmatch(value["boot_id"]):
        raise PassSummaryRefused("boot_id")
    if type(value["occurred_at"]) is not str or not _OCCURRED_AT.fullmatch(value["occurred_at"]):
        raise PassSummaryRefused("occurred_at")
    generation = value["generation"]
    if generation is not None and (type(generation) is not int or generation < 0):
        raise PassSummaryRefused("generation")
    granted = value["granted"]
    if (type(granted) is not list or len(granted) > _MAX_UNITS
            or [_unit(u) for u in granted] != sorted(set(granted))):
        raise PassSummaryRefused("granted")
    withheld = value["withheld"]
    if type(withheld) is not list or len(withheld) > _MAX_UNITS:
        raise PassSummaryRefused("withheld")
    for item in withheld:
        if type(item) is not dict or set(item) != set(_WITHHELD_KEYS):
            raise PassSummaryRefused("withheld")
        _unit(item["unit"])
        if type(item["reason"]) is not str or not _LABEL.fullmatch(item["reason"]):
            raise PassSummaryRefused("withheld")
    units = [item["unit"] for item in withheld]
    if units != sorted(set(units)) or set(units) & set(granted):
        raise PassSummaryRefused("withheld")
    _labels(value["missing_producers"], "missing_producers")
    if value["failed_health_checks"] is not None:
        _labels(value["failed_health_checks"], "failed_health_checks")
    sequence = value["ledger_sequence"]
    if type(sequence) is not int or sequence < 1:
        raise PassSummaryRefused("ledger_sequence")
    return value


def build_summary(*, boot_id: str, occurred_at: str, generation: Optional[int],
                  granted: Iterable[str], withheld: Mapping[str, str],
                  missing_producers: Iterable[str],
                  health_findings: Optional[Mapping[str, str]],
                  ledger_sequence: int) -> dict:
    """The summary of one recorded pass, checked before it is returned.

    `withheld` maps a unit to its ledger reason; only the label before the
    colon is kept. `health_findings` maps a check name to its finding, or
    is `None` when the pass collected none.
    """

    failed = None
    if health_findings is not None:
        failed = sorted({name for name, word in health_findings.items() if word != "ok"})
    return check_summary({
        "schema": PASS_SUMMARY_SCHEMA,
        "boot_id": boot_id,
        "occurred_at": occurred_at,
        "generation": generation,
        "granted": sorted(set(granted)),
        "withheld": [{"unit": unit, "reason": reason_label(withheld[unit])}
                     for unit in sorted(withheld) if unit not in set(granted)],
        "missing_producers": sorted(set(missing_producers)),
        "failed_health_checks": failed,
        "ledger_sequence": ledger_sequence,
    })


def encode_summary(value: dict) -> bytes:
    data = json.dumps(check_summary(value), separators=(",", ":")).encode("ascii")
    if len(data) > PASS_SUMMARY_LIMIT:
        raise PassSummaryRefused("size")
    return data


def _no_duplicates(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise PassSummaryRefused("duplicate key")
    return dict(pairs)


def inspect_pass_summary(root: Path = Path("/"), *, owner_uid: int = 0):
    """`("read", summary)`, `("absent", None)` or `("refused", None)`. Read-only.

    Read only if the file is exactly what the controller writes: a regular
    file owned by root, mode ``0644``, one link, below the protected parent,
    no symbolic link at any step, within the size limit and the closed
    shape. Whether it belongs to this boot is the caller's question.
    """

    try:
        parent = open_marker_parent(root, owner_uid=owner_uid)
    except (OSError, GrantMarkerRefused):
        return "refused", None
    if parent is None:
        return "absent", None
    try:
        try:
            fd = os.open(PASS_SUMMARY_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                         | os.O_NONBLOCK, dir_fd=parent)
        except FileNotFoundError:
            return "absent", None
        except OSError:
            return "refused", None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                    or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1
                    or info.st_size > PASS_SUMMARY_LIMIT):
                return "refused", None
            data = os.read(fd, PASS_SUMMARY_LIMIT + 1)
        finally:
            os.close(fd)
    except OSError:
        return "refused", None
    finally:
        os.close(parent)
    if len(data) > PASS_SUMMARY_LIMIT:
        return "refused", None
    try:
        value = json.loads(data.decode("ascii"), object_pairs_hook=_no_duplicates)
        return "read", check_summary(value)
    except (UnicodeDecodeError, ValueError):
        return "refused", None


#: What the units snapshot says about the summary: read and this boot's;
#: none written in this boot (no pass completed, or a narrowing removed it);
#: refused by the checks above; written in another boot; or this boot's id
#: could not be read, so whose it is cannot be said.
PASS_OBSERVATIONS = ("read", "absent", "refused", "stale", "boot_unknown")
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")


def current_boot_id(path: Path = _BOOT_ID_PATH) -> Optional[str]:
    try:
        value = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return value if _BOOT_ID.fullmatch(value) else None


def observe_pass_summary(root: Path = Path("/"), *, owner_uid: int = 0,
                         boot_id: Optional[str] = None) -> dict:
    """`{"status": <PASS_OBSERVATIONS>, "summary": <summary or None>}`.

    The summary is kept only when it is this boot's; a summary from another
    boot is `stale` and is not passed on.
    """

    status, summary = inspect_pass_summary(root, owner_uid=owner_uid)
    if status != "read":
        return {"status": status, "summary": None}
    if boot_id is None:
        return {"status": "boot_unknown", "summary": None}
    if summary["boot_id"] != boot_id:
        return {"status": "stale", "summary": None}
    return {"status": "read", "summary": summary}


def check_observation(value) -> dict:
    """The units snapshot's `activation_pass` field, or `PassSummaryRefused`."""

    if type(value) is not dict or set(value) != {"status", "summary"}:
        raise PassSummaryRefused("observation")
    if value["status"] not in PASS_OBSERVATIONS:
        raise PassSummaryRefused("observation")
    if value["status"] == "read":
        check_summary(value["summary"])
    elif value["summary"] is not None:
        raise PassSummaryRefused("observation")
    return value
