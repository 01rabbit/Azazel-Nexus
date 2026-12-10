"""The installer's note of persistent masks it removed (ADR-0025).

An older build masked the grantable units with links to `/dev/null` under
`/etc/systemd/system`. The controller now places and lifts only runtime masks,
so it cannot lift those links, and a granted unit behind one would never
start. `packaging/install.sh` removes them and leaves this note; the next pass
records the units it names in the activation ledger and then deletes the
note. The note names units only: no path, time or text from the host.

The installer cannot tell its own old link from a mask an operator placed by
hand, so the record is what lets an operator see which units lost a mask.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Optional

from .activation_markers import GRANTABLE_UNITS

__all__ = [
    "INSTALL_UNMASK_NOTE",
    "INSTALL_UNMASK_SCHEMA",
    "InstallUnmaskRefused",
    "consume_install_unmask",
    "read_install_unmask",
]

#: Relative to the root the pass runs against.
INSTALL_UNMASK_NOTE = "var/lib/azazel/state/install-unmask.json"
INSTALL_UNMASK_SCHEMA = "azazel-install-unmask/v1"
_MAX_BYTES = 4096


class InstallUnmaskRefused(Exception):
    """The note exists but is not one the installer wrote; `label` is fixed."""

    def __init__(self, label: str) -> None:
        super().__init__(label)
        self.label = label


def _read_root_file(path: Path, owner_uid: int) -> Optional[bytes]:
    """The note's bytes, or None when absent; refuses anything but a small owned file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise InstallUnmaskRefused("not_a_root_file") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                or info.st_mode & 0o022 or info.st_size > _MAX_BYTES):
            raise InstallUnmaskRefused("not_a_root_file")
        return os.read(fd, _MAX_BYTES + 1)
    finally:
        os.close(fd)


def read_install_unmask(root: Path = Path("/"), *, owner_uid: int = 0) -> Optional[list]:
    """The sorted units the installer unmasked, or None when there is no note.

    Raises `InstallUnmaskRefused` for a note that is not a small regular
    file owned by `owner_uid` (root on a node) and writable by it alone, is
    not exactly `{"schema", "units"}` with this schema, or names a unit
    outside the grantable set, an empty list or a duplicate.
    """
    raw = _read_root_file(root / INSTALL_UNMASK_NOTE, owner_uid)
    if raw is None:
        return None
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InstallUnmaskRefused("malformed") from None
    if type(document) is not dict or set(document) != {"schema", "units"}:
        raise InstallUnmaskRefused("malformed")
    if document["schema"] != INSTALL_UNMASK_SCHEMA:
        raise InstallUnmaskRefused("unknown_schema")
    units = document["units"]
    if (type(units) is not list or not units
            or any(type(unit) is not str for unit in units)
            or len(set(units)) != len(units)):
        raise InstallUnmaskRefused("malformed")
    if not set(units) <= GRANTABLE_UNITS:
        raise InstallUnmaskRefused("unit_not_grantable")
    return sorted(units)


def consume_install_unmask(root: Path = Path("/")) -> None:
    """Delete the note once its record is in the ledger; absent is fine."""
    try:
        os.unlink(root / INSTALL_UNMASK_NOTE)
    except FileNotFoundError:
        pass
