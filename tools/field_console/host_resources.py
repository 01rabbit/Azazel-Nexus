"""Host resource readings for the `resources` section (ADR-0020).

Read when `status` runs, from files any account may read; nothing is
written, no process is started and no daemon is asked. Each group of values
carries its own state: `measured`, or `unknown` with a fixed reason
(`absent`, `permission_denied`, `unparsable`, `not_reported`). A value that
was not read is `None`, never 0.

Not read, by design (see ADR-0020 and its security review):

* ACPI and platform thermal zones: slow (tens of milliseconds per read on the
  pilot), because they query the embedded controller;
* RAPL energy counters: root-only since CVE-2020-8694;
* power-supply identity (`serial_number`, `model_name`, `manufacturer`) and
  the supply's own name: supplies are reported by kind and index;
* `energy_full_design` (an asset characteristic, battery wear);
* any hwmon value but the `coretemp` package sensor's `high` and `crit`
  limits (the CPU's own thresholds, as `sensors` shows them);
* cgroup files of any unit and `/proc/<pid>`.

The pressure files are writable by every account (writing one registers a
trigger); they are opened for reading only, like every other file here.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

__all__ = ["BATTERY_FIELDS", "PRESSURE_RESOURCES", "READ_REASONS", "read_resources"]

#: The fixed reasons a group or a value was not measured.
READ_REASONS = ("absent", "permission_denied", "unparsable", "not_reported")
PRESSURE_RESOURCES = ("cpu", "memory", "io")
#: `/proc/meminfo` keys copied, and the names they carry (bytes).
MEMINFO_KEYS = (("MemTotal", "total_bytes"), ("MemAvailable", "available_bytes"),
                ("SwapTotal", "swap_total_bytes"), ("SwapFree", "swap_free_bytes"))
#: Battery attribute files read, and the names they carry. Units as the
#: kernel reports them: micro-watt-hours, micro-watts, micro-volts.
BATTERY_FIELDS = (("status", "charge_state"), ("capacity", "capacity_percent"),
                  ("capacity_level", "capacity_level"), ("energy_now", "energy_now_uwh"),
                  ("energy_full", "energy_full_uwh"), ("power_now", "power_now_uw"),
                  ("voltage_now", "voltage_now_uv"))
#: Kernel words copied for a battery's `status` and `capacity_level`; any
#: other word is not copied (`None`, listed under `not_reported`).
BATTERY_STATUS_WORDS = frozenset({"Unknown", "Charging", "Discharging", "Not charging", "Full"})
BATTERY_LEVEL_WORDS = frozenset({"Unknown", "Critical", "Low", "Normal", "High", "Full"})
PACKAGE_THERMAL_TYPE = "x86_pkg_temp"
#: Bounds that keep a malformed host from growing the view.
MAX_SUPPLIES = 8
MAX_ZONES = 64
MAX_CPUS = 512
_READ_LIMIT = 4096


class _Unread(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _read(path: Path) -> str:
    """The text of one small file, opened read-only. Raises `_Unread`."""

    try:
        with open(path, "rb") as stream:
            raw = stream.read(_READ_LIMIT + 1)
    except FileNotFoundError:
        raise _Unread("absent") from None
    except PermissionError:
        raise _Unread("permission_denied") from None
    except OSError:
        # sysfs answers some attributes with ENODATA or EIO when the device
        # does not report them.
        raise _Unread("not_reported") from None
    if len(raw) > _READ_LIMIT:
        raise _Unread("unparsable")
    try:
        return raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise _Unread("unparsable") from None


def _int(text: str) -> int:
    try:
        value = int(text, 10)
    except ValueError:
        raise _Unread("unparsable") from None
    if value < 0 or value > 2**53 - 1:
        raise _Unread("unparsable")
    return value


def _number(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise _Unread("unparsable") from None
    if not (0 <= value < 1e9):
        raise _Unread("unparsable")
    return value


def _unknown(reason: str, **values) -> dict:
    return {"status": "unknown", "reason_code": reason, **values}


def _pressure_line(fields: list) -> dict:
    values = dict(field.split("=", 1) for field in fields if "=" in field)
    if set(values) != {"avg10", "avg60", "avg300", "total"}:
        raise _Unread("unparsable")
    return {"avg10": _number(values["avg10"]), "avg60": _number(values["avg60"]),
            "avg300": _number(values["avg300"]), "total_us": _int(values["total"])}


def _pressure(proc: Path, resource: str) -> dict:
    try:
        lines = {}
        for line in _read(proc / "pressure" / resource).splitlines():
            kind, *fields = line.split()
            if kind in ("some", "full"):
                lines[kind] = _pressure_line(fields)
        if "some" not in lines:
            raise _Unread("unparsable")
    except _Unread as unread:
        return _unknown(unread.reason, some=None, full=None)
    # `full` is absent for cpu on older kernels and all zero on newer ones.
    return {"status": "measured", "reason_code": None, "some": lines["some"],
            "full": lines.get("full")}


def _memory(proc: Path) -> dict:
    empty = {name: None for _, name in MEMINFO_KEYS}
    try:
        found = {}
        for line in _read_long(proc / "meminfo").splitlines():
            key, _, rest = line.partition(":")
            parts = rest.split()
            if key in dict(MEMINFO_KEYS) and parts:
                if len(parts) != 2 or parts[1] != "kB":
                    raise _Unread("unparsable")
                found[dict(MEMINFO_KEYS)[key]] = _int(parts[0]) * 1024
        if "total_bytes" not in found or "available_bytes" not in found:
            raise _Unread("not_reported")
    except _Unread as unread:
        return _unknown(unread.reason, **empty)
    return {"status": "measured", "reason_code": None, **{**empty, **found}}


def _read_long(path: Path) -> str:
    # /proc/meminfo is about 1.5 KiB; allow a larger kernel's without reading
    # an unbounded file.
    try:
        with open(path, "rb") as stream:
            raw = stream.read(4 * _READ_LIMIT + 1)
    except FileNotFoundError:
        raise _Unread("absent") from None
    except PermissionError:
        raise _Unread("permission_denied") from None
    except OSError:
        raise _Unread("not_reported") from None
    if len(raw) > 4 * _READ_LIMIT:
        raise _Unread("unparsable")
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        raise _Unread("unparsable") from None


def _load(proc: Path) -> dict:
    try:
        parts = _read(proc / "loadavg").split()
        if len(parts) < 3:
            raise _Unread("unparsable")
        avg = [_number(part) for part in parts[:3]]
    except _Unread as unread:
        return _unknown(unread.reason, avg1=None, avg5=None, avg15=None)
    return {"status": "measured", "reason_code": None, "avg1": avg[0], "avg5": avg[1],
            "avg15": avg[2]}


def _entries(directory: Path, limit: int) -> list:
    """Sorted entry names, at most `limit`. Raises `_Unread`."""

    try:
        names = sorted(os.listdir(directory))
    except FileNotFoundError:
        raise _Unread("absent") from None
    except PermissionError:
        raise _Unread("permission_denied") from None
    except OSError:
        raise _Unread("not_reported") from None
    return names[:limit]


def _battery(path: Path, index: int) -> dict:
    entry = {"index": index}
    missing = []
    for attribute, name in BATTERY_FIELDS:
        try:
            text = _read(path / attribute)
            if attribute == "status":
                value = text if text in BATTERY_STATUS_WORDS else None
            elif attribute == "capacity_level":
                value = text if text in BATTERY_LEVEL_WORDS else None
            else:
                value = _int(text)
                if attribute == "capacity" and value > 100:
                    value = None
        except _Unread:
            value = None
        entry[name] = value
        if value is None:
            missing.append(name)
    entry["not_reported"] = missing
    return entry


def _power(sys_class: Path) -> dict:
    base = sys_class / "power_supply"
    try:
        names = _entries(base, MAX_SUPPLIES)
    except _Unread as unread:
        return _unknown(unread.reason, mains=[], batteries=[])
    mains, batteries = [], []
    for name in names:
        try:
            kind = _read(base / name / "type")
        except _Unread:
            continue
        if kind == "Mains":
            try:
                online: Optional[bool] = {"0": False, "1": True}[_read(base / name / "online")]
            except (_Unread, KeyError):
                online = None
            mains.append({"index": len(mains), "online": online})
        elif kind == "Battery":
            batteries.append(_battery(base / name, len(batteries)))
    if not mains and not batteries:
        return _unknown("not_reported", mains=[], batteries=[])
    return {"status": "measured", "reason_code": None, "mains": mains, "batteries": batteries}


def _celsius(path: Path) -> Optional[float]:
    try:
        millidegrees = int(_read(path), 10)
    except (_Unread, ValueError):
        return None
    return round(millidegrees / 1000, 1) if -50_000 <= millidegrees <= 150_000 else None


def _package_limits(sys_class: Path) -> dict:
    """The CPU package's own `high` and `crit` limits, as `sensors` shows them.

    Read from the `coretemp` hwmon: the sensor labelled "Package id 0", or its
    first sensor. `None` where the hardware reports none.
    """

    limits = {"high_celsius": None, "crit_celsius": None}
    base = sys_class / "hwmon"
    try:
        devices = _entries(base, MAX_ZONES)
    except _Unread:
        return limits
    for device in devices:
        try:
            if _read(base / device / "name") != "coretemp":
                continue
        except _Unread:
            continue
        index = "1"
        for n in range(1, 9):
            try:
                if _read(base / device / f"temp{n}_label") == "Package id 0":
                    index = str(n)
                    break
            except _Unread:
                continue
        limits["high_celsius"] = _celsius(base / device / f"temp{index}_max")
        limits["crit_celsius"] = _celsius(base / device / f"temp{index}_crit")
        break
    return limits


def _thermal(sys_class: Path) -> dict:
    limits = _package_limits(sys_class)
    base = sys_class / "thermal"
    try:
        names = [name for name in _entries(base, MAX_ZONES) if name.startswith("thermal_zone")]
    except _Unread as unread:
        return _unknown(unread.reason, package_celsius=[], **limits)
    readings, reason = [], "not_reported"
    for name in names:
        try:
            if _read(base / name / "type") != PACKAGE_THERMAL_TYPE:
                continue
        except _Unread:
            continue
        try:
            millidegrees = int(_read(base / name / "temp"), 10)
        except ValueError:
            reason = "unparsable"
            continue
        except _Unread as unread:
            reason = unread.reason
            continue
        if -50_000 <= millidegrees <= 150_000:
            readings.append(round(millidegrees / 1000, 1))
        else:
            reason = "unparsable"
    if not readings:
        return _unknown(reason, package_celsius=[], **limits)
    return {"status": "measured", "reason_code": None, "package_celsius": readings, **limits}


def _throttle(sys_devices: Path) -> dict:
    base = sys_devices / "system" / "cpu"
    try:
        cpus = [name for name in _entries(base, MAX_CPUS + 64)
                if name.startswith("cpu") and name[3:].isdigit()][:MAX_CPUS]
    except _Unread as unread:
        return _unknown(unread.reason, cpus_read=0, core_events=None, package_events=None)
    core, package, read, reason = 0, 0, 0, "not_reported"
    for cpu in cpus:
        try:
            core += _int(_read(base / cpu / "thermal_throttle" / "core_throttle_count"))
            # One counter per package, repeated in each of its CPUs.
            package = max(package, _int(_read(base / cpu / "thermal_throttle" / "package_throttle_count")))
            read += 1
        except _Unread as unread:
            reason = unread.reason
    if not read:
        return _unknown(reason, cpus_read=0, core_events=None, package_events=None)
    return {"status": "measured", "reason_code": None, "cpus_read": read,
            "core_events": core, "package_events": package}


def read_resources(root: Optional[Path] = None) -> dict:
    """Every group, read now. Never raises.

    `root` stands in for `/` (a test's fixture tree); by default the host's
    own `/proc` and `/sys` are read. `AZAZEL_ROOT` does not move them: it
    names where Nexus keeps its files, not where the kernel reports.
    """

    base = Path("/") if root is None else Path(root)
    proc, sys_class, sys_devices = base / "proc", base / "sys" / "class", base / "sys" / "devices"
    groups = {}
    for name, read in (
            ("pressure", lambda: {r: _pressure(proc, r) for r in PRESSURE_RESOURCES}),
            ("memory", lambda: _memory(proc)),
            ("load", lambda: _load(proc)),
            ("power", lambda: _power(sys_class)),
            ("thermal", lambda: _thermal(sys_class)),
            ("throttle", lambda: _throttle(sys_devices))):
        try:
            groups[name] = read()
        except Exception:  # noqa: BLE001 - one group failing leaves the others
            groups[name] = _unknown("unparsable")
    return groups
