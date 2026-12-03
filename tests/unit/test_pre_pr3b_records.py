"""An older build's remote route records, written by that build's own writers (PR3b).

`tests/fixtures/pre-pr3b-mio/root` holds what the build before PR3b
(`fbd6d87`) wrote with its entry service, router and snapshot writer (see
`generate.py` next to it):

- a route ledger whose capability records carry the remote route's trust,
  topology and health, whose availability rows carry the remote observation
  and its trust word, and whose selections list the remote candidate as
  excluded;
- entryd's operator snapshot and the UI's copy of it (`mio-status/v1`) with
  the same remote dimensions.

This build must read both without error and show none of the remote
dimensions in `status` or the UI; restart on that ledger, keep its bytes and
chain (only appending), and record its own reading in its own shape.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
FIXTURE = REPO / "tests" / "fixtures" / "pre-pr3b-mio" / "root"
STATE = "var/lib/azazel/state/mio"
SEGMENT = f"{STATE}/route/2026-12-02.jsonl"
SNAPSHOT = "var/lib/azazel/run/mio-status/status.json"
UI_COPY = "var/lib/azazel/run/ui-read/mio/status.json"
#: 2026-12-02T10:00:00Z: the fixture's day, so retention never ages it out.
DAY = 1_796_205_600.0
FIXTURE_SHA256 = {
    SNAPSHOT: "6b4c19abd594397270a0b1afa613f4ac4bdbc554b95f5d3190891f08dc4f6b7e",
    SEGMENT: "e261d98d576a7017bd037f67f68663dc638ae19d0608b653160358eddb766072",
    UI_COPY: "6b4c19abd594397270a0b1afa613f4ac4bdbc554b95f5d3190891f08dc4f6b7e",
}
#: What the older build wrote about the remote route. None of it may be shown.
RETIRED_TEXT = ("remote", "no_verified_egress", "topology", "remote_unavailable",
                "remote_trust", "remote_removed")
THIS_BUILD = {"profile": "CORE", "resource": "core_reserve_unmeasured",
              "health": {"local": "not_admitted"}}


def _events(path: Path) -> list[dict]:
    return [json.loads(line)["event"] for line in path.read_text(encoding="utf-8").splitlines()]


def test_the_fixture_is_the_one_the_old_build_wrote():
    got = {str(p.relative_to(FIXTURE)): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in sorted(FIXTURE.rglob("*")) if p.is_file()}
    assert got == FIXTURE_SHA256
    events = _events(FIXTURE / SEGMENT)
    capability = [e for e in events if e["event_type"] == "mio.capability.transition"]
    assert capability and all(set(e["reasons"]) == {"profile", "resource", "trust", "health",
                                                   "topology"} for e in capability)
    selected = [e for e in events if e["event_type"] == "mio.route.selected"]
    assert selected and all(any(c["candidate"] == "remote" for c in e["candidates"])
                            for e in selected)
    assert all("remote" in e for e in events if e["event_type"] == "mio.entry.availability")
    snapshot = json.loads((FIXTURE / SNAPSHOT).read_text())
    assert snapshot["schema"] == "azazel-nexus/mio-status/v1"
    assert snapshot["reasons"]["health"]["remote"] == "unavailable"


@pytest.fixture
def root(tmp_path, monkeypatch):
    from azazel_nexus_runtime import mio_socket_client as client
    from azazel_nexus_runtime import runtime_paths

    from azazel_nexus.route_ledger import RouteChain

    target = tmp_path / "root"
    shutil.copytree(FIXTURE, target)
    for directory in (target / STATE, target / STATE / "route"):
        directory.chmod(0o700)
    monkeypatch.setenv("AZAZEL_ROOT", str(target))
    monkeypatch.setattr(runtime_paths, "ROOT", target)
    monkeypatch.setattr(client.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(client.grp, "getgrnam", lambda _: SimpleNamespace(gr_gid=os.getgid()))
    RouteChain(target / STATE / "route").verify()
    return target


def _status(argv):
    from azazel_nexus.cli import main

    out, err = io.StringIO(), io.StringIO()
    try:
        main(argv, out=out, err=err)
    except SystemExit:
        pass
    assert out.getvalue()
    return out.getvalue(), err.getvalue()


def _shown_nothing_retired(text):
    found = [word for word in RETIRED_TEXT if word in text]
    assert not found, found


@pytest.mark.parametrize("reader", ["operator", "ui"])
def test_status_reads_the_old_records_and_shows_no_remote_dimension(root, reader):
    """Before entryd restarts: the ledger's last record and the snapshot are
    both the old build's, and both are read."""
    argv = (["--snapshot-reader", "ui"] if reader == "ui" else []) + ["status", "--json"]
    out, err = _status(argv)
    _shown_nothing_retired(out + err)
    view = json.loads(out)
    mio = view["sections"]["mio"]
    if reader == "operator":
        # The route ledger is readable here; its last record is accepted.
        assert mio["reading"]["state"] == "CORE"
        assert mio["reading"]["reasons"] == THIS_BUILD
    assert view["schema"] == "azazel-nexus/status-view/3"
    snapshot = view["sections"]["mio_status"]["snapshot"]
    assert snapshot is not None and snapshot["recorded"] is True
    # Read as the older build's version, which the copy keeps (ADR-0007 D6),
    # and shown without the remote dimensions.
    assert snapshot["schema"] == "azazel-nexus/mio-status/v1"
    assert snapshot["reasons"] == THIS_BUILD
    text, err = _status((["--snapshot-reader", "ui"] if reader == "ui" else []) + ["status"])
    _shown_nothing_retired(text + err)


def test_the_ui_view_shows_no_remote_dimension(root, tmp_path):
    from azazel_nexus_runtime import ui_serve
    from test_ui_serve import Harness

    ui = Harness(tmp_path / "h", source=ui_serve.LiveSource())
    try:
        sid, _ = ui.login()
        view = ui.request("GET", "/api/view", headers=[("Cookie", f"azui_session={sid}")])
        assert view.status == 200
        _shown_nothing_retired(view.body.decode("utf-8"))
    finally:
        ui.close()


def _start():
    from azazel_nexus_runtime import mio_entryd as entry
    from azazel_nexus_runtime import runtime_paths
    from azazel_nexus_runtime.mio_route_ledger import RouteLedger
    from azazel_nexus_runtime.mio_router import MioRouter

    router = MioRouter(clock=lambda: "2026-12-02T10:00:00+00:00")
    router.ledger = RouteLedger(runtime_paths.mio_state_dir(), clock=lambda: DAY)
    service = entry.MioEntryService(router=router, clock=lambda: DAY, wall_clock=lambda: DAY)
    service.local.observe = lambda **_: "local_not_admitted"
    service.router.ledger.prepare()
    service.router._record({"event_type": "mio.entry.started"}, reserved=True)
    return service


def test_entryd_restarts_on_the_old_ledger_and_records_its_own_shape(root):
    from azazel_nexus_runtime import mio_entryd as entry
    from azazel_nexus_runtime.principal import Principal, PrincipalClass

    from azazel_nexus.operator_snapshots import read_mio_status
    from azazel_nexus.route_ledger import RouteChain
    from azazel_nexus.sanitizer import PrivacyClass

    before = (root / SEGMENT).read_bytes()
    service = _start()
    # Restored as written: the next carried record would repeat it exactly.
    assert service._last_capability["reasons"]["trust"] == "not-checked"
    # The snapshot written from it is this build's version, with no remote
    # dimension.
    snapshot = service.status_snapshot()
    assert snapshot["schema"] == "azazel-nexus/mio-status/v2"
    assert snapshot["reasons"] == THIS_BUILD
    assert read_mio_status(json.dumps(snapshot).encode()) == snapshot
    service.reconcile_capability()
    operator = Principal(1001, 1001, 1, frozenset({PrincipalClass.OPERATOR}))
    service.handle(SimpleNamespace(
        verb=entry.ROUTE_VERB, principal=operator,
        arguments={"privacy_class": PrivacyClass.P0_PUBLIC.value, "deadline_ms": 1000}))
    again = _start()                          # and once more on what this build wrote
    again.reconcile_capability()

    now = (root / SEGMENT).read_bytes()
    assert now.startswith(before) and len(now) > len(before)
    RouteChain(root / STATE / "route").verify()
    new = _events(root / SEGMENT)[len(before.splitlines()):]
    transitions = [e for e in new if e["event_type"] == "mio.capability.transition"]
    # One change: the old shape to this build's. The restart after it is no change.
    assert [e["reasons"] for e in transitions] == [THIS_BUILD]
    assert again._last_capability == {"state": "CORE", "reasons": THIS_BUILD}
    for event in new:
        text = json.dumps(event)
        assert "remote" not in text and "topology" not in text, event


def test_status_after_the_restart_reads_this_builds_record(root):
    service = _start()
    service.reconcile_capability()
    out, err = _status(["status", "--json"])
    _shown_nothing_retired(out + err)
    reading = json.loads(out)["sections"]["mio"]["reading"]
    assert reading["reasons"] == THIS_BUILD
