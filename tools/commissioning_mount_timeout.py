#!/usr/bin/env python3
"""The commissioning mount timeout: the installer's check, and the measurement (ADR-0025).

`packaging/install.sh` runs `check` with `-IS` before it writes anything.
The operator runs `record` as root once on each of three commissioning boots
where the TPM unlocked the commissioning volume
([commissioning rehearsal](../docs/hil-runbooks/commissioning-rehearsal.md)).
Both load `azazel_nexus_runtime.commissioning_mount_timeout` by path (the
runtime need not be installed yet).

`record` asks the running systemd, with a fixed absolute argv, a fixed
environment, no shell and a timeout, for two monotonic timestamps: the start
of the system manager and the moment the mapped device became active. Their
difference is this boot's unlock time. It refuses when the device is not
active this boot, when the commissioning path is not a mount point, or when
this boot was already measured.

Usage:
  commissioning_mount_timeout.py check [ROOT]
  commissioning_mount_timeout.py record
Exit 0 when the check passes or the measurement was recorded, 1 when it
does not, 2 on bad arguments. Output is fixed words and numbers only.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional, Sequence

_RUNTIME_MODULE = (Path(__file__).resolve().parents[1]
                   / "runtime/src/azazel_nexus_runtime/commissioning_mount_timeout.py")
SYSTEMCTL = "/usr/bin/systemctl"
#: `systemd-escape -p --suffix=device /dev/mapper/azn-commissioning`
DEVICE_UNIT = "dev-mapper-azn\\x2dcommissioning.device"
_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C",
        "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"}


def _load():
    name = "_commissioning_mount_timeout"
    spec = importlib.util.spec_from_file_location(name, _RUNTIME_MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _show(*argv: str) -> dict:
    try:
        result = subprocess.run([SYSTEMCTL, "show", *argv], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=20, env=_ENV, check=False)
    except (OSError, subprocess.SubprocessError):
        return {}
    if result.returncode != 0 or len(result.stdout) > 65536:
        return {}
    values = {}
    for line in result.stdout.decode("ascii", "replace").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key] = value
    return values


def unlock_seconds(show=_show) -> Optional[float]:
    """This boot's unlock time, or `None` when the device is not active."""
    manager = show("-p", "UserspaceTimestampMonotonic")
    device = show("-p", "ActiveState", "-p", "ActiveEnterTimestampMonotonic", DEVICE_UNIT)
    try:
        start = int(manager["UserspaceTimestampMonotonic"])
        active = int(device["ActiveEnterTimestampMonotonic"])
    except (KeyError, ValueError):
        return None
    if device.get("ActiveState") != "active" or start <= 0 or active <= start:
        return None
    return (active - start) / 1_000_000


def check(module, root: Path) -> int:
    try:
        finding = module.check_mount_timeout(root)
    except module.MountTimeoutRefused as refused:
        print(f"commissioning mount timeout: unreadable ({refused.label})")
        return 1
    if finding.label == "not_configured":
        print("commissioning mount timeout: not_configured (no fstab line for "
              f"{module.COMMISSIONING_MOUNT})")
        return 0
    basis = (f"{finding.measurements} measured boot(s) x {module.MARGIN}"
             if finding.measurements >= module.REQUIRED_MEASUREMENTS
             else f"fewer than {module.REQUIRED_MEASUREMENTS} measured boots")
    print(f"commissioning mount timeout: {finding.label} (configured {finding.configured_s:g} s,"
          f" minimum {finding.minimum_s} s from {basis})")
    return 0 if finding.label == "ok" else 1


def append_measurement(module, root: Path, boot_id: str, unlock_s: float) -> list:
    """Add this boot's measurement; refuses a boot measured twice.

    Written to a temporary file beside the record and renamed over it, root
    `0644`, so a reader sees the old record or the new one.
    """
    measurements = list(module.read_measurements(root))
    if any(m["boot_id"] == boot_id for m in measurements):
        raise module.MountTimeoutRefused("boot_already_measured")
    measurements.append({"boot_id": boot_id, "unlock_s": round(float(unlock_s), 3)})
    measurements = measurements[-16:]
    value = {"schema": module.RECORD_SCHEMA, "measurements": measurements}
    module.check_record(value)
    path = Path(root) / module.RECORD
    temporary = path.with_name(path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o644)
    try:
        os.fchmod(fd, 0o644)
        os.write(fd, json.dumps(value, sort_keys=True).encode("utf-8") + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    return measurements


def record(module, root: Path = Path("/"), *, show=_show, boot_id_path: Path = _BOOT_ID,
           is_mount=os.path.ismount) -> int:
    if not is_mount(str(root / module.COMMISSIONING_MOUNT.lstrip("/"))):
        print("not recorded: the commissioning volume is not mounted")
        return 1
    seconds = unlock_seconds(show)
    if seconds is None:
        print("not recorded: the commissioning device is not active this boot")
        return 1
    try:
        boot_id = boot_id_path.read_text(encoding="ascii").strip().replace("-", "")
        measurements = append_measurement(module, root, boot_id, seconds)
    except module.MountTimeoutRefused as refused:
        print(f"not recorded: {refused.label}")
        return 1
    except OSError:
        print("not recorded: the record could not be written")
        return 1
    print(f"recorded: unlock {seconds:.1f} s; {len(measurements)} boot(s) measured; "
          f"minimum device timeout now {module.minimum_device_timeout(measurements)} s")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["check"] and len(argv) <= 2:
        return check(_load(), Path(argv[1] if len(argv) == 2 else "/"))
    if argv == ["record"]:
        if os.geteuid() != 0:
            print("not recorded: run as root")
            return 1
        return record(_load())
    print("usage: commissioning_mount_timeout.py check [ROOT] | record", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
