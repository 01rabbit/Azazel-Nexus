#!/usr/bin/env python3
"""The installer's residue check: files, then the running host (ADR-0012, ADR-0013).

`packaging/install.sh` runs this, with `-IS`, before it writes anything.
It loads `azazel_nexus_runtime.retired_residue` by path (the runtime is not
installed yet) for everything that can be read from files, and with `--live`
adds what only the running host can answer:

- the units of every removed component that systemd still has loaded or
  active (`systemctl show`), which can outlive their unit files until a
  `daemon-reload` or a stop;
- the `inet azazel_decoy` table in the kernel's ruleset (`nft list tables`),
  which an older build's network helper created at run time. The
  Edge-directed decoy of ADR-0029 uses the same name (D7): a table of that
  name is accepted only when `nft -j list table inet azazel_decoy` shows
  exactly this product's table (its comment and its two chains,
  `decoy_contract.is_own_table`); the removed design's table, and anything
  else under the name, is still refused.

The tools run with a fixed absolute argv, a fixed environment, no shell,
bounded output and a timeout. This lives in `tools/`, not in the runtime:
the runtime's daemons start no processes, and the activation pass does not
need these answers (see the runtime module's docstring).

A tool that is absent, fails, times out or answers incompletely is an
answer that could not be had, and refuses (`systemd:unverifiable`,
`nft:unverifiable`) on every host: whether a host once ran an older build
cannot be told from what is left on it, so a live install requires a running
systemd and the `nft` tool (Debian package `nftables`) everywhere. The
non-live path (DESTDIR staging, no service manager) checks files only.

Usage: retired_residue_live.py [--live] [ROOT]   (--live only for /)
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
                   / "runtime/src/azazel_nexus_runtime/retired_residue.py")
_DECOY_CONTRACT = (Path(__file__).resolve().parents[1]
                   / "runtime/src/azazel_nexus_runtime/decoy_contract.py")
_READ_LIMIT = 4 * 1024 * 1024
_NFT_TABLE = b"azazel_decoy"


def _load_decoy_contract():
    """ADR-0029's fixed table facts, by path (standard library only)."""
    name = "_decoy_contract"
    spec = importlib.util.spec_from_file_location(name, _DECOY_CONTRACT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _load_runtime_module():
    name = "_retired_residue"
    spec = importlib.util.spec_from_file_location(name, _RUNTIME_MODULE)
    module = importlib.util.module_from_spec(spec)
    # Registered before it runs: its dataclass resolves its own module.
    sys.modules[name] = module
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


#: Every value systemd documents for these properties. Anything else is an
#: answer this check does not understand.
_LOAD_STATES = frozenset({"stub", "loaded", "not-found", "bad-setting", "error",
                          "merged", "masked"})
_ACTIVE_STATES = frozenset({"active", "reloading", "inactive", "failed", "activating",
                            "deactivating", "maintenance", "refreshing"})
_PROPERTIES = ("Id", "LoadState", "ActiveState")


def _systemd_states(output: bytes, legacy_units: Sequence[str]) -> dict[str, dict[str, str]]:
    """`systemctl show` parsed strictly: one complete block per legacy unit.

    A missing or extra block, a block without one of the three properties, a
    property given twice, a line that is not `key=value` or a value systemd
    does not define is not an answer, and raises.
    """
    try:
        text = output.decode("ascii")
    except UnicodeDecodeError:
        raise _Unverifiable from None
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in text.split("\n") + [""]:
        if not line:
            if current:
                blocks.append(current)
                current = {}
            continue
        key, separator, value = line.partition("=")
        if not separator or key not in _PROPERTIES or key in current:
            raise _Unverifiable
        current[key] = value
    states: dict[str, dict[str, str]] = {}
    for block in blocks:
        if set(block) != set(_PROPERTIES):
            raise _Unverifiable
        unit = block["Id"]
        if (unit not in legacy_units or unit in states
                or block["LoadState"] not in _LOAD_STATES
                or block["ActiveState"] not in _ACTIVE_STATES):
            raise _Unverifiable
        states[unit] = block
    if set(states) != set(legacy_units):
        raise _Unverifiable
    return states


def live_residue(tools: LiveTools, legacy_units: Sequence[str]) -> set[str]:
    """The labels only the running host can give.

    Every answer is required. A tool that is absent, fails, times out or
    answers incompletely refuses (`systemd:unverifiable`, `nft:unverifiable`):
    a live install needs a running systemd and the `nft` tool (Debian package
    `nftables`) on every host, a freshly installed OS included.
    """

    found: set[str] = set()
    try:
        output = _run([*tools.systemctl, "show", "--no-pager",
                       "--property=" + ",".join(_PROPERTIES), *legacy_units], tools.timeout)
        states = _systemd_states(output, legacy_units)
    except _Unverifiable:
        found.add("systemd:unverifiable")
    else:
        for unit, block in states.items():
            if block["LoadState"] != "not-found":
                found.add(f"loaded:{unit}")
            if block["ActiveState"] != "inactive":
                found.add(f"active:{unit}")

    try:
        tables = _run([*tools.nft, "list", "tables"], tools.timeout)
        lines = [line.split() for line in tables.decode("ascii").splitlines() if line.strip()]
        if any(len(words) != 3 or words[0] != "table" for words in lines):
            raise _Unverifiable
    except (_Unverifiable, UnicodeDecodeError):
        found.add("nft:unverifiable")
    else:
        if ["table", "inet", _NFT_TABLE.decode()] in lines:
            # ADR-0029 D7: this product's own decoy table is not residue.
            try:
                listed = _run([*tools.nft, "-j", "list", "table", "inet",
                               _NFT_TABLE.decode()], tools.timeout)
                own = _load_decoy_contract().is_own_table(listed.decode("utf-8"))
            except (_Unverifiable, UnicodeDecodeError):
                found.add("nft:unverifiable")
            else:
                if not own:
                    found.add("nft:table inet azazel_decoy")
    return found


def residue(root: Path = Path("/"), *, live: Optional[LiveTools] = None) -> tuple[str, ...]:
    module = _load_runtime_module()
    found = set(module.residue(root))
    if live is not None:
        found |= live_residue(live, module.LEGACY_UNITS)
    return tuple(sorted(found))


def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    live = None
    if args[:1] == ["--live"]:
        live = LiveTools()
        args = args[1:]
    if len(args) > 1 or (live is not None and args not in ([], ["/"])):
        print("usage: retired_residue_live.py [--live] [ROOT]  (--live only for /)",
              file=sys.stderr)
        return 2
    found = residue(Path(args[0]) if args else Path("/"), live=live)
    for label in found:
        print(label)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
