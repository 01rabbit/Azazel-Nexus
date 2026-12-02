"""What a pre-first-light install of Deception Lite could have left on a host.

Deception Lite was removed on 2026-12-02 (`AGENTS.md`). This build installs
none of it and grants none of it, but a host that once ran an older build may
still carry its units, wrappers, AppArmor profiles, account, network
namespace or grant markers. Nothing in this build manages them any more, so a
host that still has any of them is refused rather than left half-managed:

- `packaging/install.sh` refuses to install (it calls this module), and
- the activation pass reports the node unhealthy (`activation_health`,
  check `retired_deception`), so nothing is granted.

Detection only. Nothing here stops, deletes or moves anything; the operator
retires the residue by the procedure in `docs/operations.md` ("Retiring a
pre-first-light Deception Lite install"). The decoy's evidence and refusal
logs under the intake's state directory are **not** residue: they are audit
evidence, this build never reads or removes them, and they never block.

Each finding is one of the fixed labels below, never text read from the
host, so a finding can be logged and shown without disclosing anything.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

__all__ = ["LEGACY_UNITS", "residue", "main"]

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
_PROFILE_LIMIT = 4 * 1024 * 1024


def _exists(path: Path) -> bool:
    # lexists: a dangling mask link is residue too.
    return os.path.lexists(path)


def residue(root: Path = Path("/")) -> tuple[str, ...]:
    """The fixed labels of every residue found under `root`, sorted.

    A location that cannot be read is reported as found (`...:unreadable`):
    an unknown answer refuses like a positive one.
    """

    root = Path(root)
    found: set[str] = set()
    for directory in _UNIT_DIRS:
        for unit in LEGACY_UNITS:
            for name in (unit, unit + ".d"):
                relative = f"{directory}/{name}"
                if _exists(root / relative):
                    found.add(relative)
    for relative in _PATHS:
        if _exists(root / relative):
            found.add(relative)
    markers = root / _MARKERS
    try:
        names = sorted(os.listdir(markers)) if markers.is_dir() else []
    except OSError:
        found.add(f"{_MARKERS}:unreadable")
        names = []
    for unit in LEGACY_UNITS:
        if unit in names:
            found.add(f"{_MARKERS}/{unit}")
    passwd = root / "etc/passwd"
    try:
        lines = passwd.read_text(encoding="utf-8", errors="replace").splitlines() \
            if passwd.exists() else []
    except OSError:
        found.add("etc/passwd:unreadable")
        lines = []
    if any(line.startswith("azdecoy:") for line in lines):
        found.add("account:azdecoy")
    profiles = root / _KERNEL_PROFILES
    if _exists(profiles):
        try:
            with open(profiles, "rb") as stream:
                loaded = stream.read(_PROFILE_LIMIT + 1)
        except OSError:
            found.add(f"{_KERNEL_PROFILES}:unreadable")
        else:
            if len(loaded) > _PROFILE_LIMIT:
                found.add(f"{_KERNEL_PROFILES}:unreadable")
            elif any(line.startswith(b"azazel-decoy") for line in loaded.splitlines()):
                found.add(f"{_KERNEL_PROFILES}:azazel-decoy")
    return tuple(sorted(found))


def require_none(root: Path = Path("/")) -> None:
    """Raise when any residue is present (the activation health probe)."""

    found = residue(root)
    if found:
        raise RuntimeError("retired Deception Lite residue present")


def main(argv: list[str] | None = None) -> int:
    """`python -m azazel_nexus_runtime.retired_deception [ROOT]`.

    Prints each label on its own line and exits 1 when anything is found, 0
    when nothing is. Used by `packaging/install.sh` before it changes the host.
    """

    args = sys.argv[1:] if argv is None else argv
    if len(args) > 1:
        print("usage: retired_deception [ROOT]", file=sys.stderr)
        return 2
    found = residue(Path(args[0]) if args else Path("/"))
    for label in found:
        print(label)
    return 1 if found else 0


if __name__ == "__main__":  # pragma: no cover - exercised through install.sh
    raise SystemExit(main())
