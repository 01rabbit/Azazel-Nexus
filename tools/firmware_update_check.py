#!/usr/bin/env python3
"""Warn when fwupd waits for a reboot on a node whose commissioning volume is TPM-bound.

The pilot incident of 2026-12-12: fwupd had written a Secure Boot signature
database update ("UEFI CA", 2011 to 2023) and marked it as needing a reboot.
The next boot measured the new database into PCR 7, the TPM refused to
unseal the commissioning volume (bound to PCR 4+7+8+9), and the activation
pass granted nothing. See docs/operations.md, "Firmware and Secure Boot
updates on a TPM-bound node".

`packaging/install.sh` runs `check /` on a live install and prints the
answer as a warning. It never refuses and never changes anything: whether to
apply, postpone or stage a firmware update, and how to re-enrol, are the
owner's decisions. An operator may run it by hand as root at any time.

What is read:
  * ``ROOT/etc/crypttab``: is any volume unlocked with ``tpm2-device=``?
  * ``fwupdmgr get-history --json`` (fixed absolute argv, fixed environment,
    no shell, a timeout): is any device or release in the state
    ``needs-reboot`` (or the device flag of that name)? fwupd 2.x writes the
    state as a string, older releases as the number 4; both are accepted.

Usage:
  firmware_update_check.py check [ROOT]
Output is one line of fixed words and a count. Exit 0 when there is nothing
to warn about, 1 when there is (or when the history could not be read on a
TPM-bound node), 2 on bad arguments.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Optional, Sequence

FWUPDMGR = "/usr/bin/fwupdmgr"
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C",
        "NO_COLOR": "1", "TERM": "dumb"}
_TIMEOUT_S = 30
_CRYPTTAB_LIMIT = 65536
_HISTORY_LIMIT = 4 * 1024 * 1024
#: `FWUPD_UPDATE_STATE_NEEDS_REBOOT`: its string, and its number before 2.x.
_NEEDS_REBOOT = ("needs-reboot", 4)


def tpm_bound(crypttab: str) -> bool:
    """True when a crypttab entry unlocks with the TPM (`tpm2-device=`)."""
    for line in crypttab.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0].startswith("#"):
            continue
        if any(option.startswith("tpm2-device=") for option in fields[3].split(",")):
            return True
    return False


def needs_reboot(history) -> int:
    """How many devices or releases in fwupd's history wait for a reboot."""
    count = 0
    stack = [history]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            state = item.get("UpdateState")
            flags = item.get("Flags")
            if (state in _NEEDS_REBOOT and type(state) is not bool) or (
                    isinstance(flags, list) and "needs-reboot" in flags):
                count += 1
            stack.extend(item.values())
    return count


def _read_crypttab(root: Path) -> Optional[str]:
    try:
        with open(root / "etc" / "crypttab", "rb") as handle:
            raw = handle.read(_CRYPTTAB_LIMIT + 1)
    except FileNotFoundError:
        return ""
    except OSError:
        return None
    if len(raw) > _CRYPTTAB_LIMIT:
        return None
    return raw.decode("utf-8", "replace")


def _history():
    """fwupd's history as parsed JSON, or None when it could not be read."""
    if not Path(FWUPDMGR).is_file():
        return None
    try:
        result = subprocess.run([FWUPDMGR, "get-history", "--json"], env=_ENV,
                                stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=_TIMEOUT_S, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if len(result.stdout) > _HISTORY_LIMIT:
        return None
    try:
        return json.loads(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def check(root: Path, history=_history) -> tuple[int, str]:
    crypttab = _read_crypttab(root)
    if crypttab is None:
        return 1, "crypttab_unreadable"
    if not tpm_bound(crypttab):
        return 0, "not_tpm_bound"
    if not Path(FWUPDMGR).is_file() and history is _history:
        return 0, "tpm_bound fwupd_absent"
    value = history()
    if value is None:
        return 1, "tpm_bound fwupd_history_unreadable"
    pending = needs_reboot(value)
    if pending:
        return 1, f"tpm_bound fwupd_needs_reboot {pending}"
    return 0, "tpm_bound no_pending_reboot"


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] != "check" or len(args) > 2:
        print("usage: firmware_update_check.py check [ROOT]", file=sys.stderr)
        return 2
    code, line = check(Path(args[1] if len(args) == 2 else "/"))
    print(line)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
