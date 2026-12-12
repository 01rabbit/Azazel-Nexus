"""`az-units-observe`: write the packaged units' states for operators (U2).

Runs once per `azazel-units-observe.timer` period as `azprobe`, the account
that already reads one unit's state for the Edge probe, with `AF_UNIX` only
and `IPAddressDeny=any`. It reads `LoadState`/`ActiveState`/`SubState` of
the fixed `operator_snapshots.OBSERVED_UNITS` through
`systemd_bus.UnitStatesReader` (read-only; no unit name is taken from
anyone), and which grantable units hold this boot's grant marker under
`/run/azazel-activation/granted/` (read-only, `grant_marker.inspect_grant_marker`;
ADR-0025), and this boot's activation pass summary beside them (read-only,
`activation_pass_summary.observe_pass_summary`; ADR-0027), and writes
`units-status/v3` into its own leaf
(`/var/lib/azazel/run/units-status`, `2750 azprobe:azazel-operator`).

It takes no argument, it decides nothing, and no unit requires or binds to
it: stopping it, or its timer, leaves every other unit as it was; the
snapshot then goes stale and status says so.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Callable, Optional, Sequence

from azazel_nexus.activation_pass_summary import current_boot_id, observe_pass_summary
from azazel_nexus.grant_marker import inspect_grant_marker
from azazel_nexus.operator_snapshots import GRANTABLE_OBSERVED_UNITS, UNITS_BYTES, units_snapshot

__all__ = ["activation_pass", "granted_units", "main", "observe"]


def granted_units(root: Path = Path("/"), *, owner_uid: int = 0) -> list:
    """The grantable units whose marker is exactly what a pass writes."""

    return [unit for unit in GRANTABLE_OBSERVED_UNITS
            if inspect_grant_marker(unit, root, owner_uid=owner_uid) is not None]


def activation_pass(root: Path = Path("/"), *, owner_uid: int = 0) -> dict:
    """This boot's pass summary as the observer found it (ADR-0027)."""

    return observe_pass_summary(root, owner_uid=owner_uid, boot_id=current_boot_id())


def observe(reader, *, clock: Callable[[], float] = time.time,
            granted: Callable[[], list] = granted_units,
            summary: Callable[[], dict] = activation_pass) -> dict:
    """One `units-status/v3` snapshot from one pass of `reader.read_all()`.

    The markers are read before the states, so a grant written between the
    two reads is missed for one period rather than shown beside a state from
    before it. A unit whose start job is still queued just after the pass
    reads inactive too; the next period shows it started.
    """

    found = granted()
    last_pass = summary()
    return units_snapshot(reader.read_all(), clock(), found, last_pass)


def main(argv: Optional[Sequence[str]] = None, *, reader=None,
         clock: Callable[[], float] = time.time) -> int:
    from .runtime_paths import ui_copy_path, units_status_path
    from .status_snapshot import SnapshotWriter
    from .systemd_bus import UnitStatesReader

    if argv is None:
        argv = sys.argv[1:]
    if argv:
        raise SystemExit("az-units-observe takes no arguments")
    reader = reader if reader is not None else UnitStatesReader()
    writer = SnapshotWriter(units_status_path(), lambda: observe(reader, clock=clock),
                            limit=UNITS_BYTES, interval_s=0, name="az-units-observe",
                            ui_path=ui_copy_path("units_status"))
    return 0 if writer.write() else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
