"""What a pre-first-light install of Deception Lite could have left on a host.

Deception Lite was removed on 2026-12-02 (ADR-0012). This build installs and
grants none of it, but a host that once ran an older build may still carry
its units, wrappers, AppArmor profiles, account, network namespace, firewall
table or grant markers, and a unit may still be loaded or running after its
file was deleted. Nothing in this build manages any of it, so such a host is
refused rather than left half-managed:

- `packaging/install.sh` refuses to install. It runs
  `tools/retired_deception_live.py`, which adds to this module what only the
  running host can answer: the units systemd has loaded or is running, and
  the `inet azazel_decoy` table in the kernel's ruleset. A host that once had an Azazel install and on which a
  live check cannot be made is refused as well; a clean OS install is the
  way past that.
- the activation pass reports the node unhealthy (`activation_health`,
  check `retired_deception`), so nothing is granted. At boot it checks the
  files, the running units' cgroups, the kernel's interfaces and profiles,
  and whether a firewall configuration would load the old table. It does not
  start tools: the live ruleset was checked by the installer, and the old
  table was never persisted by the product, so after the retirement's reboot
  it can come back only from such a configuration.

Every location is examined with an explicit `lstat`/`open`. Only "does not
exist" (`ENOENT`, `ENOTDIR`) counts as absent; any other error is reported as
a fixed `...:unverifiable` label and refuses like a finding.

Detection only. Nothing here stops, deletes or moves anything; the operator
retires the residue by the procedure in `docs/operations.md` ("Retiring a
pre-first-light Deception Lite install"). The decoy's evidence and refusal
logs under the intake's state directory are **not** residue: they are audit
evidence, this build never reads or removes them, and they never block.

Each finding is one of the fixed labels below, never text read from the
host, so a finding can be logged and shown without disclosing anything.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
from pathlib import Path
from typing import Callable, Optional

__all__ = ["LEGACY_UNITS", "residue", "require_none", "main"]

#: Every unit file an older build installed for Deception Lite.
LEGACY_UNITS = (
    "azazel-decoy-nsd.service",
    "azazel-decoy-netd.service",
    "azazel-decoyd.service",
    "azazel-decoy-verify.service",
    "azazel-decoy-verify.timer",
    "azazel-decoy-trip.target",
)
#: Where a unit file, a mask link or a drop-in directory for one could be.
_UNIT_DIRS = (
    "usr/lib/systemd/system",
    "lib/systemd/system",
    "etc/systemd/system",
    "run/systemd/system",
)
#: Fixed paths, relative to the root, each its own label.
_PATHS = (
    "usr/libexec/azazel/az-decoy-netd",
    "usr/libexec/azazel/az-decoyd",
    "etc/apparmor.d/azazel-decoy-nsd",
    "etc/apparmor.d/azazel-decoy-netd",
    "etc/apparmor.d/azazel-decoy-verify",
    "etc/apparmor.d/azazel-decoyd",
    "run/netns/azazel-decoy",
    "sys/class/net/az-decoy-host0",
    "var/lib/azazel/decoy",
    "var/lib/azazel/run/decoy-intake",
)
_MARKERS = "run/azazel-activation/granted"
_KERNEL_PROFILES = "sys/kernel/security/apparmor/profiles"
#: A running service has a cgroup of its own under the system slice.
_CGROUP_SLICE = "sys/fs/cgroup/system.slice"
#: Firewall configurations a loader reads at boot. The product never wrote
#: the decoy table into any of them; an operator might have.
_FIREWALL_FILES = (
    "etc/nftables.conf",
    "etc/nftables.d",
    "etc/iptables/rules.v4",
    "etc/iptables/rules.v6",
)
_NFT_TABLE = b"azazel_decoy"
_READ_LIMIT = 4 * 1024 * 1024
#: What makes a host one that ever had an Azazel install.
_PRIOR_INSTALL = "var/lib/azazel"


class _Unverifiable(Exception):
    """A location exists or might, and cannot be examined."""


def _present(path: Path) -> bool:
    """True if `path` exists (a dangling link included); raise if unknown."""
    try:
        os.lstat(path)
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR):
            return False
        raise _Unverifiable from None
    return True


def _read(path: Path) -> Optional[bytes]:
    """The file's bytes, None if absent; raise if it cannot be read whole."""
    try:
        with open(path, "rb") as stream:
            data = stream.read(_READ_LIMIT + 1)
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        raise _Unverifiable from None
    if len(data) > _READ_LIMIT:
        raise _Unverifiable
    return data


def _names(path: Path) -> Optional[list[str]]:
    """The entries of a directory, None if absent; raise if unreadable."""
    try:
        return sorted(os.listdir(path))
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        raise _Unverifiable from None


def _check(found: set[str], label: str, probe: Callable[[], bool]) -> None:
    try:
        if probe():
            found.add(label)
    except _Unverifiable:
        found.add(f"{label}:unverifiable")


def _files(root: Path, found: set[str]) -> None:
    for directory in _UNIT_DIRS:
        for unit in LEGACY_UNITS:
            for name in (unit, unit + ".d"):
                relative = f"{directory}/{name}"
                _check(found, relative, lambda r=relative: _present(root / r))
    for relative in _PATHS:
        _check(found, relative, lambda r=relative: _present(root / r))

    try:
        markers = _names(root / _MARKERS) or []
    except _Unverifiable:
        found.add(f"{_MARKERS}:unverifiable")
        markers = []
    for unit in LEGACY_UNITS:
        if unit in markers:
            found.add(f"{_MARKERS}/{unit}")

    def account() -> bool:
        passwd = _read(root / "etc/passwd")
        return passwd is not None and any(
            line.startswith(b"azdecoy:") for line in passwd.splitlines())
    _check(found, "account:azdecoy", account)

    def profile() -> bool:
        loaded = _read(root / _KERNEL_PROFILES)
        return loaded is not None and any(
            line.startswith(b"azazel-decoy") for line in loaded.splitlines())
    _check(found, f"{_KERNEL_PROFILES}:azazel-decoy", profile)

    for unit in LEGACY_UNITS:
        if unit.endswith(".service"):
            relative = f"{_CGROUP_SLICE}/{unit}"
            _check(found, f"running:{unit}", lambda r=relative: _present(root / r))

    for relative in _FIREWALL_FILES:
        def persisted(r=relative) -> bool:
            path = root / r
            try:
                info = os.lstat(path)
            except OSError as error:
                if error.errno in (errno.ENOENT, errno.ENOTDIR):
                    return False
                raise _Unverifiable from None
            if stat.S_ISDIR(info.st_mode):
                return any(_NFT_TABLE in (_read(path / name) or b"")
                           for name in (_names(path) or []))
            return _NFT_TABLE in (_read(path) or b"")
        _check(found, f"firewall-config:{relative}", persisted)


def residue(root: Path = Path("/")) -> tuple[str, ...]:
    """The fixed labels of every residue found under `root`, sorted.

    Files, cgroups, kernel interfaces and profiles, firewall configuration:
    what can be read without running anything. The installer adds the
    running systemd's and kernel ruleset's answers
    (`tools/retired_deception_live.py`); this runtime module starts nothing.
    """

    root = Path(root)
    found: set[str] = set()
    _files(root, found)
    return tuple(sorted(found))


def require_none(root: Path = Path("/")) -> None:
    """Raise when any residue is present (the activation health probe)."""

    if residue(root):
        raise RuntimeError("retired Deception Lite residue present")


def main(argv: Optional[list[str]] = None) -> int:
    """`retired_deception.py [ROOT]`.

    Prints each label on its own line and exits 1 when anything is found, 0
    when nothing is, 2 on bad arguments.
    """

    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) > 1:
        print("usage: retired_deception [ROOT]", file=sys.stderr)
        return 2
    found = residue(Path(args[0]) if args else Path("/"))
    for label in found:
        print(label)
    return 1 if found else 0


if __name__ == "__main__":  # pragma: no cover - exercised through install.sh
    raise SystemExit(main())
