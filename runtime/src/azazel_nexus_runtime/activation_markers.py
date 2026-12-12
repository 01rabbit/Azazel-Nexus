"""Per-boot grant markers: absence withholds, presence grants nothing (#206 P4).

`docs/activation-observe-baseline.md` §5. Masking at the boot pass cannot stop
a start job that systemd queued before the pass ran (VM-confirmed), so every
governed loop unit carries
``ConditionPathExists=/run/azazel-activation/granted/<unit>``. The controller
creates that file only for the units **this** pass granted, after recording
the decision; a unit without its marker is skipped by PID 1
(``unmet condition check``) instead of started.

Why not ``/run/azazel/activation``: ``/run/azazel`` is where units' nested
``RuntimeDirectory=`` leaves live (``azazel/mio`` and ``azazel/fetch``
did, until ADR-0016), and systemd chowns a runtime directory to the
starting unit's account (recursively) and removes it when that unit stops.
When ``/run/azazel`` itself was the shared ``RuntimeDirectory=`` of the
controller and several loop units, a loop daemon would have come to own the
markers and the controller's own exit would have deleted them (that exit
also removed the directory under the loop units' feet: #206 P6, so no unit
declares the bare name any more). Markers stay out of any runtime-directory
tree regardless. ``/run/azazel-activation`` is a separate
root-owned ``0755`` directory created by ``systemd-tmpfiles``
(``packaging/tmpfiles.d/azazel-nexus-bootstrap.conf``), like the M.I.O.
identity handoff, and no unit names it as a runtime directory.

A marker is an empty root-owned ``0644`` file in a root-owned ``0755``
``granted/`` directory that each pass removes first (before any decision)
and recreates only when it grants something. It grants nothing by itself:
the unit must still be unmasked and enabled by the pass, ``/run`` is cleared
at every kernel boot (a soft-reboot keeps it, so the selected bootstrap path
removes the markers too: #251 L-7), and the controller still never starts a
unit.

This module uses the standard library only, so importing it cannot keep
the controller from its mandatory narrowing.
"""

from __future__ import annotations

import os
from pathlib import Path
import stat
from typing import Iterable

from azazel_nexus.activation_pass_summary import (
    PASS_SUMMARY_FILE,
    encode_summary,
    inspect_pass_summary,
)
from azazel_nexus.grant_marker import (
    GRANT_MARKER_DIRECTORY,
    GRANT_MARKER_DIRECTORY_FLAGS as _DIR_FLAGS,
    GRANT_MARKER_LEAF as _LEAF,
    GrantMarkerRefused,
    MarkerIdentity,
    check_marker_unit as _check_unit,
    grant_marker_path,
    inspect_grant_marker as _inspect_grant_marker,
    open_marker_parent,
    verify_marker_directory,
)

__all__ = [
    "present_grant_markers",
    "read_pass_summary",
    "remove_pass_summary",
    "write_pass_summary",
    "MarkerIdentity",
    "inspect_grant_marker",
    "GRANTABLE_UNITS",
    "NON_GRANTABLE_MARKER_UNITS",
    "MARKER_GUARDED_UNITS",
    "GRANT_MARKER_DIRECTORY",
    "GrantMarkerRefused",
    "grant_marker_path",
    "reset_grant_markers",
    "write_grant_markers",
    "withdraw_grant_marker",
]

#: The only units a pass may grant and mark: the SUPPORTING loop units
#: (§6.2, phase P4; the loop's audit writer `azazel-auditd-loop.service`
#: since ADR 0008), `azazel-edge-core.service` (EDGE_BASELINE, phase P5),
#: which the library still grants only on launchable, boot-bound Edge
#: evidence. The single source for the pass's scope check, this writer and
#: the unit-content and loaded-unit checks (#253).
GRANTABLE_UNITS = frozenset({
    "azazel-auditd-loop.service",
    "azazel-decoy-evidence.service",
    "azazel-decoy-shape.service",
    "azazel-decoy.service",
    "azazel-edge-core.service",
    "azazel-edge-gateway.service",
    "azazel-edge-intaked.service",
    "azazel-edge-probed.service",
    "azazel-incident-explaind.service",
    "azazel-knowledge-lited.service",
    "azazel-mio-advised.service",
    "azazel-mio-entryd.service",
    "azazel-mio-referenced.service",
    "azazel-wan-suricata.service",
})

#: Unit files guarded by per-boot grant markers that no pass may ever mint.
#: Empty; the set and its branches stay so that a future unit can be
#: guarded without being grantable.
NON_GRANTABLE_MARKER_UNITS = frozenset()

#: Units whose files and loaded systemd definitions must be checked for the
#: per-boot marker guard. This includes units the pass can never grant.
MARKER_GUARDED_UNITS = GRANTABLE_UNITS | NON_GRANTABLE_MARKER_UNITS

#: The owner of the marker directories and files. Private test seam only.
_OWNER = 0


def reset_grant_markers(root: Path = Path("/")) -> None:
    """Remove every marker and the `granted/` directory; called before any decision.

    A missing parent means no marker can exist. Anything unexpected inside
    `granted/` (a directory) refuses rather than being guessed at; the
    caller treats a refusal as a pass that must not proceed.
    """
    parent = open_marker_parent(root, owner_uid=_OWNER)
    if parent is None:
        return
    try:
        try:
            info = os.stat(_LEAF, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(info.st_mode):
            os.unlink(_LEAF, dir_fd=parent)
            return
        leaf = os.open(_LEAF, _DIR_FLAGS, dir_fd=parent)
        try:
            for entry in os.scandir(leaf):
                if entry.is_dir(follow_symlinks=False):
                    raise GrantMarkerRefused("unexpected directory among grant markers")
                os.unlink(entry.name, dir_fd=leaf)
        finally:
            os.close(leaf)
        os.rmdir(_LEAF, dir_fd=parent)
    finally:
        os.close(parent)


def inspect_grant_marker(unit: str, root: Path = Path("/")) -> MarkerIdentity | None:
    """Read the same protected marker used by the CORE status readers."""
    return _inspect_grant_marker(unit, root, owner_uid=_OWNER)


def present_grant_markers(root: Path = Path("/")) -> tuple[str, ...] | None:
    """The units whose marker is in place now, or `None` when that cannot be said.

    Read-only. Every entry of `granted/` must be a marker exactly as a pass
    writes it (`inspect_grant_marker`) for a grantable unit; anything else in
    the directory, or a directory that cannot be read, is `None`. An absent
    directory is `()`.
    """
    try:
        parent = open_marker_parent(root, owner_uid=_OWNER)
    except (OSError, GrantMarkerRefused):
        return None
    if parent is None:
        return ()
    try:
        try:
            leaf = os.open(_LEAF, _DIR_FLAGS, dir_fd=parent)
        except FileNotFoundError:
            return ()
        try:
            verify_marker_directory(leaf, owner_uid=_OWNER)
            names = sorted(entry.name for entry in os.scandir(leaf))
        finally:
            os.close(leaf)
    except (OSError, GrantMarkerRefused):
        return None
    finally:
        os.close(parent)
    if not set(names) <= GRANTABLE_UNITS:
        return None
    if any(inspect_grant_marker(name, root) is None for name in names):
        return None
    return tuple(names)


def read_pass_summary(root: Path = Path("/")):
    """`inspect_pass_summary` with the marker owner: `(status, summary)`. Read-only."""
    return inspect_pass_summary(root, owner_uid=_OWNER)


def write_grant_markers(units: Iterable[str], root: Path = Path("/")) -> tuple[str, ...]:
    """Create `granted/` fresh and one empty marker per unit; nothing else.

    Refuses when the parent directory is absent or foreign, or when
    `granted/` already exists (the pass removes it first, so an existing one
    was created by something else in between).
    """
    names = sorted({_check_unit(unit) for unit in units})
    if not names:
        return ()
    if not set(names) <= GRANTABLE_UNITS:
        raise GrantMarkerRefused("grant marker for a unit no pass grants")
    parent = open_marker_parent(root, owner_uid=_OWNER)
    if parent is None:
        raise GrantMarkerRefused("grant marker directory unavailable")
    try:
        os.mkdir(_LEAF, 0o755, dir_fd=parent)
        leaf = os.open(_LEAF, _DIR_FLAGS, dir_fd=parent)
        try:
            os.fchmod(leaf, 0o755)
            verify_marker_directory(leaf, owner_uid=_OWNER)
            for name in names:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                             | os.O_CLOEXEC, 0o644, dir_fd=leaf)
                try:
                    os.fchmod(fd, 0o644)
                finally:
                    os.close(fd)
            present = sorted(entry.name for entry in os.scandir(leaf))
            if present != names:
                raise GrantMarkerRefused("grant markers differ from this pass's grants")
        finally:
            os.close(leaf)
    finally:
        os.close(parent)
    return tuple(names)


def withdraw_grant_marker(unit: str, root: Path = Path("/")) -> None:
    """Withdraw a single route before the controller publishes READY."""
    name = _check_unit(unit)
    if name not in GRANTABLE_UNITS:
        raise GrantMarkerRefused("grant marker for a unit no pass grants")
    parent = open_marker_parent(root, owner_uid=_OWNER)
    if parent is None:
        raise GrantMarkerRefused("grant marker directory unavailable")
    try:
        leaf = os.open(_LEAF, _DIR_FLAGS, dir_fd=parent)
        try:
            verify_marker_directory(leaf, owner_uid=_OWNER)
            os.unlink(name, dir_fd=leaf)
        finally:
            os.close(leaf)
    finally:
        os.close(parent)


_SUMMARY_TEMPORARY = ".last-pass.tmp"


def remove_pass_summary(root: Path = Path("/")) -> None:
    """Remove this boot's pass summary (ADR-0027); a missing one is fine.

    Called where the markers are removed: before a pass decides, and by an
    emergency narrowing, so a summary never outlives the grant it describes.
    """
    parent = open_marker_parent(root, owner_uid=_OWNER)
    if parent is None:
        return
    try:
        for name in (_SUMMARY_TEMPORARY, PASS_SUMMARY_FILE):
            try:
                os.unlink(name, dir_fd=parent)
            except FileNotFoundError:
                pass
    finally:
        os.close(parent)


def write_pass_summary(summary: dict, root: Path = Path("/")) -> None:
    """Write the summary of a recorded pass, root-owned ``0644``, by rename.

    A reader sees the previous file or this one, never a partial one. The
    content is checked against the closed shape before anything is written.
    """
    data = encode_summary(summary)
    parent = open_marker_parent(root, owner_uid=_OWNER)
    if parent is None:
        raise GrantMarkerRefused("activation directory unavailable")
    try:
        try:
            os.unlink(_SUMMARY_TEMPORARY, dir_fd=parent)
        except FileNotFoundError:
            pass
        fd = os.open(_SUMMARY_TEMPORARY, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                     | os.O_CLOEXEC, 0o644, dir_fd=parent)
        try:
            os.fchmod(fd, 0o644)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(_SUMMARY_TEMPORARY, PASS_SUMMARY_FILE,
                  src_dir_fd=parent, dst_dir_fd=parent)
    finally:
        os.close(parent)
