#!/usr/bin/env python3
"""The installer's residue check: files, then the running host (ADR-0012).

`packaging/install.sh` runs this, with `-IS`, before it writes anything.
It loads `azazel_nexus_runtime.retired_deception` by path (the runtime is not
installed yet) for everything that can be read from files, and with `--live`
adds what only the running host can answer:

- the units systemd still has loaded or active (`systemctl show`), which can
  outlive their unit files until a `daemon-reload` or a stop;
- the `inet azazel_decoy` table in the kernel's ruleset (`nft list tables`),
  which an older build's network helper created at run time.

The tools run with a fixed absolute argv, a fixed environment, no shell,
bounded output and a timeout. This lives in `tools/`, not in the runtime:
the runtime's daemons start no processes, and the activation pass does not
need these answers (see the runtime module's docstring).

A tool that is absent, fails or times out is an answer that could not be
had. On a host that has ever had an Azazel install (`/var/lib/azazel`
exists) that refuses, as `systemd:unverifiable` or `nft:unverifiable`; a
clean OS install has nothing an older build could have left running, and
needs no answer.

Usage: retired_deception_live.py [--live] [ROOT]   (--live only for /)
Exit 1 when anything is found, 0 when nothing is, 2 on bad arguments.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

_RUNTIME_MODULE = (Path(__file__).resolve().parents[1]
                   / "runtime/src/azazel_nexus_runtime/retired_deception.py")
_READ_LIMIT = 4 * 1024 * 1024
_NFT_TABLE = b"azazel_decoy"
_PRIOR_INSTALL = "var/lib/azazel"


def _load_runtime_module():
    spec = importlib.util.spec_from_file_location("_retired_deception", _RUNTIME_MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Unverifiable(Exception):
    """A tool gave no usable answer."""


@dataclass(frozen=True)
class LiveTools:
    """The running host's own answers.

    `systemctl` and `nft` are argument vectors run without a shell and with a
    fixed environment. The first element must be absolute.
    """

    systemctl: Sequence[str] = ("/usr/bin/systemctl",)
    nft: Sequence[str] = ("/usr/sbin/nft",)
    timeout: float = 20.0


def _run(argv: Sequence[str], timeout: float) -> bytes:
    if not argv or not os.path.isabs(argv[0]):
        raise _Unverifiable
    try:
        result = subprocess.run(
            list(argv), stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C",
                 "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"},
            check=False)
    except (OSError, subprocess.SubprocessError):
        raise _Unverifiable from None
    if result.returncode != 0 or len(result.stdout) > _READ_LIMIT:
        raise _Unverifiable
    return result.stdout


def live_residue(root: Path, tools: LiveTools, legacy_units: Sequence[str]) -> set[str]:
    """The labels only the running host can give."""

    found: set[str] = set()
    # A host with no Azazel state at all is a clean OS install. Anything but
    # "does not exist" counts as a prior install.
    try:
        os.lstat(root / _PRIOR_INSTALL)
        prior = True
    except FileNotFoundError:
        prior = False
    except NotADirectoryError:
        prior = False
    except OSError:
        prior = True

    try:
        output = _run([*tools.systemctl, "show", "--no-pager",
                       "--property=Id,LoadState,ActiveState", *legacy_units], tools.timeout)
    except _Unverifiable:
        if prior:
            found.add("systemd:unverifiable")
    else:
        unit = None
        for line in output.decode("ascii", "replace").splitlines():
            key, _, value = line.partition("=")
            if key == "Id":
                unit = value if value in legacy_units else None
            elif unit and key == "LoadState" and value not in ("not-found", ""):
                found.add(f"loaded:{unit}")
            elif unit and key == "ActiveState" and value not in ("inactive", ""):
                found.add(f"active:{unit}")

    try:
        tables = _run([*tools.nft, "list", "tables"], tools.timeout)
    except _Unverifiable:
        if prior:
            found.add("nft:unverifiable")
    else:
        if any(line.split()[-2:] == [b"inet", _NFT_TABLE]
               for line in tables.splitlines() if line.strip()):
            found.add("nft:table inet azazel_decoy")
    return found


def residue(root: Path = Path("/"), *, live: Optional[LiveTools] = None) -> tuple[str, ...]:
    module = _load_runtime_module()
    found = set(module.residue(root))
    if live is not None:
        found |= live_residue(Path(root), live, module.LEGACY_UNITS)
    return tuple(sorted(found))


def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    live = None
    if args[:1] == ["--live"]:
        live = LiveTools()
        args = args[1:]
    if len(args) > 1 or (live is not None and args not in ([], ["/"])):
        print("usage: retired_deception_live.py [--live] [ROOT]  (--live only for /)",
              file=sys.stderr)
        return 2
    found = residue(Path(args[0]) if args else Path("/"), live=live)
    for label in found:
        print(label)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
