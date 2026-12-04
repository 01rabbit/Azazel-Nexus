"""Read-only inspection shared by activation and the CORE status readers."""

from __future__ import annotations

import os
from pathlib import Path
import stat
from typing import NamedTuple


#: The fixed marker directory; `hardening.py` renders the same path into
#: each governed loop unit's `ConditionPathExists=`.
GRANT_MARKER_DIRECTORY = "/run/azazel-activation/granted"
EDGE_GATEWAY_UNIT = "azazel-edge-gateway.service"
_PARENT = ("run", "azazel-activation")
GRANT_MARKER_LEAF = "granted"
GRANT_MARKER_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_UNIT_LIMIT = 255


class GrantMarkerRefused(Exception):
    """The marker directory is missing, foreign, or holds unexpected entries."""


def grant_marker_path(unit: str) -> str:
    """The `ConditionPathExists=` value for one governed unit."""
    check_marker_unit(unit)
    return f"{GRANT_MARKER_DIRECTORY}/{unit}"


def check_marker_unit(unit) -> str:
    if (type(unit) is not str or not 0 < len(unit) <= _UNIT_LIMIT
            or not unit.endswith(".service") or "/" in unit or unit.startswith(".")
            or not all(char.isalnum() or char in "-_.@" for char in unit)):
        raise GrantMarkerRefused("grant marker unit name refused")
    return unit


def verify_marker_directory(fd: int, *, owner_uid: int) -> None:
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner_uid
            or info.st_mode & 0o022):
        raise GrantMarkerRefused("grant marker directory protection refused")


def open_marker_parent(root: Path, *, owner_uid: int) -> int | None:
    """`<root>/run/azazel-activation`, without following links; None if absent."""
    try:
        fd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except FileNotFoundError:
        return None  # a relocated root that does not exist holds no marker
    try:
        for component in _PARENT:
            try:
                child = os.open(component, GRANT_MARKER_DIRECTORY_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                return None
            os.close(fd)
            fd = child
            verify_marker_directory(fd, owner_uid=owner_uid)
        result, fd = fd, None
        return result
    finally:
        if fd is not None:
            os.close(fd)


class MarkerIdentity(NamedTuple):
    """Which file a marker was when it was inspected."""

    device: int
    inode: int
    ctime_ns: int


def inspect_grant_marker(unit: str, root: Path = Path("/"), *,
                         owner_uid: int = 0) -> MarkerIdentity | None:
    """The identity of a unit's grant marker if it is exactly what a pass writes.

    A regular file owned by root, mode ``0644``, one link, in a ``granted/``
    directory that is root-owned ``0755``, below the protected parent, with no
    symbolic link at any step. Anything else, including an entry that is
    missing or unreadable, is `None`: no grant. Read-only.

    A daemon that compares two readings sees a different identity the second
    time when the marker was removed, or removed and written again by a later
    pass: the grant it was admitted under is gone.
    """
    name = check_marker_unit(unit)
    try:
        parent = open_marker_parent(root, owner_uid=owner_uid)
        if parent is None:
            return None
        try:
            leaf = os.open(GRANT_MARKER_LEAF, GRANT_MARKER_DIRECTORY_FLAGS, dir_fd=parent)
            try:
                directory = os.fstat(leaf)
                if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != owner_uid
                        or stat.S_IMODE(directory.st_mode) != 0o755):
                    return None
                info = os.stat(name, dir_fd=leaf, follow_symlinks=False)
            finally:
                os.close(leaf)
        finally:
            os.close(parent)
    except (OSError, GrantMarkerRefused):
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
            or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1):
        return None
    return MarkerIdentity(info.st_dev, info.st_ino, info.st_ctime_ns)
