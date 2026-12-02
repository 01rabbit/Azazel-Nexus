"""Write the pre-PR3b M.I.O. entry fixture with the build *before* PR3b.

Not run by the test suite. It needs a checkout of the commit PR3b replaced
(`fbd6d87`), because the point is to use that build's own writers: its
`MioEntryService` (whose capability readings carry the remote route's trust,
topology and health), its router (whose selections list the remote candidate
as excluded, with the removed-transport reason), its route ledger and its
operator snapshot writer. Run from the root of that checkout:

    PYTHONPATH=src:runtime/src:tests/unit:. python3 \
        <this repository>/tests/fixtures/pre-pr3b-mio/generate.py <out-dir>

and copy `<out-dir>/root` over `tests/fixtures/pre-pr3b-mio/`.

The root holds what an upgraded node finds:

- the route ledger: `mio.entry.started`, a capability transition, two
  ordinary route requests (availability rows with the remote observation,
  selections that exclude remote, terminal and handoff rows), and a later
  capability change (the local route turning `not_admitted`);
- entryd's operator snapshot and the UI's copy of it, written by that build's
  `SnapshotWriter` (`mio-status/v1`, with the remote dimensions).

Identifiers are synthetic.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

OUT = Path(sys.argv[1]).resolve()

#: 2026-12-02T09:50:00Z: a fixed wall clock, so the rows' times are the
#: fixture's, not the run's.
NOW = 1_796_205_000.0


def build(root: Path) -> dict:
    from azazel_nexus_runtime import mio_entryd as entry
    from azazel_nexus_runtime import mio_socket_client as client
    from azazel_nexus_runtime import runtime_paths
    from azazel_nexus_runtime.mio_route_ledger import RouteLedger
    from azazel_nexus_runtime.mio_router import MioRouter
    from azazel_nexus_runtime.principal import Principal, PrincipalClass
    from azazel_nexus_runtime.runtime_paths import mio_status_path, ui_copy_path
    from azazel_nexus_runtime.status_snapshot import SnapshotWriter

    from azazel_nexus.operator_snapshots import MIO_BYTES, MIO_INTERVAL_S
    from azazel_nexus.sanitizer import PrivacyClass
    from datetime import UTC, datetime

    root.mkdir(parents=True)
    os.environ["AZAZEL_ROOT"] = str(root)
    runtime_paths.ROOT = root
    client.pwd.getpwnam = lambda _: SimpleNamespace(pw_uid=os.getuid())
    client.grp.getgrnam = lambda _: SimpleNamespace(gr_gid=os.getgid())
    state = runtime_paths.mio_state_dir()
    state.mkdir(parents=True)
    state.chmod(0o700)
    for path in (mio_status_path(), ui_copy_path("mio_status")):
        path.parent.mkdir(parents=True, exist_ok=True)

    clock = [NOW]
    router = MioRouter(clock=lambda: datetime.fromtimestamp(clock[0], UTC).isoformat())
    router.ledger = RouteLedger(state, clock=lambda: clock[0])
    service = entry.MioEntryService(router=router, clock=lambda: clock[0],
                                    wall_clock=lambda: clock[0])
    observed = ["local_unavailable"]
    service.local.observe = lambda **_: observed[0]
    service.router.ledger.prepare()
    service.router._record({"event_type": "mio.entry.started"}, reserved=True)
    service.reconcile_capability()
    operator = Principal(1001, 1001, 1, frozenset({PrincipalClass.OPERATOR}))

    def route():
        clock[0] += 11
        return service.handle(SimpleNamespace(
            verb=entry.ROUTE_VERB, principal=operator,
            arguments={"privacy_class": PrivacyClass.P0_PUBLIC.value, "deadline_ms": 1000}))

    replies = [route()]
    observed[0] = "local_not_admitted"
    replies.append(route())
    snapshot = SnapshotWriter(mio_status_path(), service.status_snapshot, limit=MIO_BYTES,
                              interval_s=MIO_INTERVAL_S, name="az-mio-entryd",
                              ui_path=ui_copy_path("mio_status"))
    assert snapshot.write(), "the snapshot was not written"
    kinds = sorted({item.event["event_type"] for item in service.router.ledger})
    last = service._last_capability
    assert set(last["reasons"]) == {"profile", "resource", "trust", "health", "topology"}, last
    selected = [item.event for item in service.router.ledger
                if item.event["event_type"] == "mio.route.selected"]
    assert all(any(c["candidate"] == "remote" for c in e["candidates"]) for e in selected)
    return {"routes": [r.get("route") for r in replies], "events": kinds,
            "last_capability": last}


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    report = {"root": build(OUT / "root")}
    (OUT / "generated.json").write_text(json.dumps(report, indent=1, sort_keys=True) + "\n")
    print("written root")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
