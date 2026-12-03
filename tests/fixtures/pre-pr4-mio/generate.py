"""Write the pre-PR4 M.I.O. entry fixture with the build *before* PR4.

Not run by the test suite. It needs a checkout of the commit PR4 replaced
(`6d0acdf`), because the point is to use that build's own writers: its
`MioEntryService` with a local route admitted and predicted, its router
(which selects the local route, attempts it and records the attempt, the
answer or the handoff), its route ledger and its operator snapshot writer.
Run from the root of that checkout:

    PYTHONPATH=src:runtime/src:tests/unit:. python3 \
        <this repository>/tests/fixtures/pre-pr4-mio/generate.py <out-dir>

and copy `<out-dir>/root` over `tests/fixtures/pre-pr4-mio/`.

The root holds what an upgraded node finds:

- the route ledger: `mio.entry.started`, a capability transition, and two
  advice requests, each of which selected the local route (admitted and
  predicted), attempted it, recorded the refused attempt and the fallback,
  and ended in the handoff after one AI attempt;
- entryd's operator snapshot and the UI's copy of it (`mio-status/v2`).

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

#: 2026-12-03T09:50:00Z: a fixed wall clock, so the rows' times are the
#: fixture's, not the run's.
NOW = 1_796_291_400.0


def build(root: Path) -> dict:
    from datetime import UTC, datetime

    from azazel_nexus_runtime import mio_entryd as entry
    from azazel_nexus_runtime import mio_socket_client as client
    from azazel_nexus_runtime import runtime_paths
    from azazel_nexus_runtime.mio_route_ledger import RouteLedger
    from azazel_nexus_runtime.mio_router import MioRouter
    from azazel_nexus_runtime.principal import Principal, PrincipalClass
    from azazel_nexus_runtime.runtime_paths import mio_status_path, ui_copy_path
    from azazel_nexus_runtime.status_snapshot import SnapshotWriter

    from azazel_nexus.mio_profile import MioProfile
    from azazel_nexus.operator_snapshots import MIO_BYTES, MIO_INTERVAL_S
    from azazel_nexus.route_evidence import Prediction
    from azazel_nexus.routing import Route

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
    router = MioRouter(clock=lambda: datetime.fromtimestamp(clock[0], UTC).isoformat(),
                       monotonic=lambda: clock[0])
    router.ledger = RouteLedger(state, clock=lambda: clock[0])
    service = entry.MioEntryService(
        router=router, clock=lambda: clock[0], wall_clock=lambda: clock[0],
        profile_reader=lambda: MioProfile.LOCAL_ONLY, local_admitted=lambda: True,
        predictions_reader=lambda: {Route.LOCAL: Prediction(
            "local", True, 100, 10, 10, False, "fixture observations")})
    router.local = service.local
    service.local.observe = lambda **_: "local_not_admitted"
    service.reference.reference = lambda *a, **k: (None, "no_pack")
    service.router.ledger.prepare()
    service.router._record({"event_type": "mio.entry.started"}, reserved=True)
    service.reconcile_capability()
    operator = Principal(1001, 1001, 1, frozenset({PrincipalClass.OPERATOR}))
    frame = {"request_id": "pre-pr4-1", "privacy_class": "P2-mission",
             "question": "SSH host-1 T1110.003",
             "context": [{"kind": "auth_log", "text": "Password spray against host-1"}]}

    def advise(request_id):
        clock[0] += 11
        return service.handle(SimpleNamespace(
            verb=entry.ADVISE_VERB, principal=operator, arguments={"deadline_ms": 2000},
            payload={**frame, "request_id": request_id}))

    results = [advise("pre-pr4-1"), advise("pre-pr4-2")]
    snapshot = SnapshotWriter(mio_status_path(), service.status_snapshot, limit=MIO_BYTES,
                              interval_s=MIO_INTERVAL_S, name="az-mio-entryd",
                              ui_path=ui_copy_path("mio_status"))
    assert snapshot.write(), "the snapshot was not written"
    events = [item.event for item in service.router.ledger]
    selected = [e for e in events if e["event_type"] == "mio.route.selected"]
    assert [e["route"] for e in selected] == ["local", "local"], selected
    return {"routes": [r.get("route") for r in results],
            "outcomes": [r.get("outcome") for r in results],
            "events": sorted({e["event_type"] for e in events})}


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    report = {"root": build(OUT / "root")}
    (OUT / "generated.json").write_text(json.dumps(report, indent=1, sort_keys=True) + "\n")
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
