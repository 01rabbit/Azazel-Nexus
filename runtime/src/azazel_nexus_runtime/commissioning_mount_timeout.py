"""The commissioning mount's device timeout against the measured unlock (ADR-0025).

The commissioning volume is unlocked at boot by the TPM
(`docs/commissioning-storage-at-boot.md` §6), and its `/etc/fstab` line
carries `x-systemd.device-timeout=`. When the unlock takes longer than that
timeout, the mount fails, the activation pass finds no commissioning record
and withholds every unit. On the pilot the timeout was 60 s and the unlock
took 51–60 s.

The minimum timeout is the longest unlock measured on this machine during
commissioning, times `MARGIN`, rounded up to a whole second. Until
`REQUIRED_MEASUREMENTS` boots have been measured the minimum is
`UNMEASURED_MINIMUM_S`, the runbooks' crypttab and fstab value (owner
decision, §5 Q4). An unlock is measured as the time from the start of the
system manager (`UserspaceTimestampMonotonic`) to the mapped device becoming
active: the device job is queued at that start, so this is never shorter
than the wait the timeout bounds.

The measurements are recorded inside the commissioning volume
(`RECORD`, `azazel-commissioning-unlock/v1`), by the operator as root with
`tools/commissioning_mount_timeout.py record` once on each of three
commissioning boots. A locked volume shows its empty mount point, so no
record is found there and the unmeasured minimum applies.

`install.sh` refuses, and the activation health check
`commissioning_mount_timeout` fails, when the configured timeout is below
the minimum or cannot be read. A host with no fstab line for the mount has
nothing to check. Read-only (the tool writes the record); standard library
only, so `tools/` can load it by path before the runtime is installed.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
from pathlib import Path

__all__ = [
    "COMMISSIONING_MOUNT",
    "MARGIN",
    "RECORD",
    "RECORD_SCHEMA",
    "REQUIRED_MEASUREMENTS",
    "UNMEASURED_MINIMUM_S",
    "MountTimeoutRefused",
    "TimeoutFinding",
    "check_mount_timeout",
    "configured_device_timeout",
    "minimum_device_timeout",
    "parse_time_span",
    "check_record",
    "read_measurements",
    "require_commissioning_mount_timeout",
]

COMMISSIONING_MOUNT = "/etc/azazel/commissioning"
RECORD = "etc/azazel/commissioning/unlock-time.json"
RECORD_SCHEMA = "azazel-commissioning-unlock/v1"
MARGIN = 2
REQUIRED_MEASUREMENTS = 3
UNMEASURED_MINIMUM_S = 300
#: systemd's `DefaultDeviceTimeoutSec=`, which applies without the option.
SYSTEMD_DEFAULT_DEVICE_TIMEOUT_S = 90
_MAX_MEASUREMENTS = 16
_MAX_RECORD_BYTES = 4096
_MAX_FSTAB_BYTES = 256 * 1024
_MAX_UNLOCK_S = 3600
_BOOT_ID = re.compile(r"[0-9a-f]{32}")
_OPTION = "x-systemd.device-timeout="
_SPAN_UNITS = {"us": 1e-6, "usec": 1e-6, "ms": 1e-3, "msec": 1e-3,
               "s": 1, "sec": 1, "second": 1, "seconds": 1,
               "m": 60, "min": 60, "minute": 60, "minutes": 60,
               "h": 3600, "hr": 3600, "hour": 3600, "hours": 3600}
_SPAN_PART = re.compile(r"(\d+(?:\.\d+)?)([a-z]*)")
#: Owner of the record and of /etc/fstab. Private test seam only.
_OWNER = 0


class MountTimeoutRefused(Exception):
    """A fixed label; never a path or exception text."""

    def __init__(self, label: str):
        super().__init__(label)
        self.label = label


class TimeoutFinding(tuple):
    """`(label, configured_s, minimum_s, measurements)`; `label` is `ok`,
    `not_configured` or `below_minimum`."""

    __slots__ = ()

    def __new__(cls, label, configured_s, minimum_s, measurements):
        return super().__new__(cls, (label, configured_s, minimum_s, measurements))

    label = property(lambda self: self[0])
    configured_s = property(lambda self: self[1])
    minimum_s = property(lambda self: self[2])
    measurements = property(lambda self: self[3])


def parse_time_span(text: str) -> float:
    """A systemd time span in seconds: `300`, `300s`, `5min`, `1min30s`.

    `0` and `infinity` mean no timeout and are `math.inf`.
    """
    text = text.strip().lower()
    if text in ("infinity", "0"):
        return math.inf
    if not text:
        raise MountTimeoutRefused("timeout_unparsable")
    total, position = 0.0, 0
    for match in _SPAN_PART.finditer(text):
        if match.start() != position:
            raise MountTimeoutRefused("timeout_unparsable")
        number, unit = match.groups()
        if unit not in _SPAN_UNITS and unit != "":
            raise MountTimeoutRefused("timeout_unparsable")
        total += float(number) * _SPAN_UNITS.get(unit, 1)
        position = match.end()
    if position != len(text):
        raise MountTimeoutRefused("timeout_unparsable")
    return math.inf if total == 0 else total


def configured_device_timeout(fstab: str):
    """Seconds the commissioning mount waits for its device; `None` without a line.

    Comments and blank lines are skipped. More than one line for the mount
    point is refused: which one systemd uses is not this reader's guess.
    """
    found = []
    for line in fstab.splitlines():
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        if len(fields) >= 2 and fields[1] == COMMISSIONING_MOUNT:
            found.append(fields)
    if not found:
        return None
    if len(found) > 1:
        raise MountTimeoutRefused("mount_listed_twice")
    options = found[0][3].split(",") if len(found[0]) >= 4 else []
    values = [o[len(_OPTION):] for o in options if o.startswith(_OPTION)]
    if len(values) > 1:
        raise MountTimeoutRefused("timeout_given_twice")
    return parse_time_span(values[0]) if values else float(SYSTEMD_DEFAULT_DEVICE_TIMEOUT_S)


def _read_owned(path: Path, limit: int, *, owner_uid: int) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise MountTimeoutRefused("unreadable") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                or info.st_mode & 0o022 or info.st_size > limit):
            raise MountTimeoutRefused("not_a_root_file")
        raw = os.read(fd, limit + 1)
    except OSError:
        raise MountTimeoutRefused("unreadable") from None
    finally:
        os.close(fd)
    if len(raw) > limit:
        raise MountTimeoutRefused("not_a_root_file")
    return raw


def check_record(value) -> list:
    if (type(value) is not dict or set(value) != {"schema", "measurements"}
            or value["schema"] != RECORD_SCHEMA or type(value["measurements"]) is not list
            or len(value["measurements"]) > _MAX_MEASUREMENTS):
        raise MountTimeoutRefused("record_malformed")
    seen = set()
    for item in value["measurements"]:
        if (type(item) is not dict or set(item) != {"boot_id", "unlock_s"}
                or type(item["boot_id"]) is not str or not _BOOT_ID.fullmatch(item["boot_id"])
                or item["boot_id"] in seen
                or type(item["unlock_s"]) not in (int, float)
                or not math.isfinite(item["unlock_s"])
                or not 0 <= item["unlock_s"] <= _MAX_UNLOCK_S):
            raise MountTimeoutRefused("record_malformed")
        seen.add(item["boot_id"])
    return value["measurements"]


def read_measurements(root: Path = Path("/"), *, owner_uid: int = _OWNER) -> list:
    """The recorded measurements; `[]` when there is no record."""
    raw = _read_owned(Path(root) / RECORD, _MAX_RECORD_BYTES, owner_uid=owner_uid)
    if raw is None:
        return []
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise MountTimeoutRefused("record_malformed") from None
    return check_record(value)


def minimum_device_timeout(measurements: list) -> int:
    if len(measurements) < REQUIRED_MEASUREMENTS:
        return UNMEASURED_MINIMUM_S
    return math.ceil(max(m["unlock_s"] for m in measurements) * MARGIN)


def check_mount_timeout(root: Path = Path("/"), *, owner_uid: int = _OWNER) -> TimeoutFinding:
    """Read-only. Raises `MountTimeoutRefused` when an input cannot be read."""
    raw = _read_owned(Path(root) / "etc" / "fstab", _MAX_FSTAB_BYTES, owner_uid=owner_uid)
    try:
        configured = None if raw is None else configured_device_timeout(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise MountTimeoutRefused("fstab_unreadable") from None
    if configured is None:
        return TimeoutFinding("not_configured", None, None, 0)
    measurements = read_measurements(root, owner_uid=owner_uid)
    minimum = minimum_device_timeout(measurements)
    label = "ok" if configured >= minimum else "below_minimum"
    return TimeoutFinding(label, configured, minimum, len(measurements))


def require_commissioning_mount_timeout(root: Path = Path("/")) -> None:
    """The activation health check: raises unless `ok` or `not_configured`."""
    if check_mount_timeout(root).label not in ("ok", "not_configured"):
        raise MountTimeoutRefused("below_minimum")
