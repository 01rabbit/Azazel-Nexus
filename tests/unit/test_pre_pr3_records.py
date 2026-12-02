"""An older build's remote opt-in state, written by that build's own writers (PR3).

`tests/fixtures/pre-pr3-mio/root` was written by the build before PR3
(`bd70a5a`): its entry service set the four remote prerequisites, confirmed
the grant, withdrew it and set one prerequisite again, around ordinary route
requests. So the route ledger holds `mio.remote.opt_in*` rows inside the
chain, and the consent store (`state/mio/remote-consent`) holds an opt-in
record. See `generate.py` next to it.

This build must start on that ledger and serve, never read or change the
consent store, never permit remote, show none of the opt-in history in
`status` or the UI, and keep the ledger's bytes and chain as written (only
appending).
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
FIXTURE = REPO / "tests" / "fixtures" / "pre-pr3-mio" / "root"
STATE = "var/lib/azazel/state/mio"
SEGMENT = f"{STATE}/route/2026-12-02.jsonl"
CONSENT = f"{STATE}/remote-consent"
#: 2026-12-02T10:00:00Z: the fixture's day, so retention never ages it out.
DAY = 1_796_205_600.0
FIXTURE_SHA256 = {
    f"{CONSENT}/opt-in.json": "9f4e47850788eb27041594222a8d23e3191d92419829619e2f5b097dd790573d",
    f"{CONSENT}/send.gate": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    SEGMENT: "26b4c3d570b092255f2e13bee3654f8d08bb57ba4a4f7f5ea62246e0e98ad20c",
}
#: Nothing of the old opt-in history may be shown: its rows, its store, its
#: operator. (The operator view's fixed vocabulary, such as the name of the
#: "remote opt-in" confirmation, is this build's own text, not old data; it
#: goes with the route model in PR3b.)
RETIRED_TEXT = ("opt_in.set", "opt_in.withdrawn", "opt_in.not_committed", "remote-consent",
                "uid:1001", "operator_request", "mio-remote-opt-in")


def _events(path: Path) -> list[dict]:
    return [json.loads(line).get("event", json.loads(line))
            for line in path.read_text(encoding="utf-8").splitlines()]


def test_the_fixture_is_the_one_the_old_build_wrote():
    got = {str(p.relative_to(FIXTURE)): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in sorted(FIXTURE.rglob("*")) if p.is_file()}
    assert got == FIXTURE_SHA256
    kinds = {e.get("event_type") for e in _events(FIXTURE / SEGMENT)}
    assert {"mio.remote.opt_in.set", "mio.remote.opt_in",
            "mio.remote.opt_in.withdrawn"} <= kinds


@pytest.fixture
def upgraded(tmp_path, monkeypatch):
    from azazel_nexus_runtime import mio_entryd as entry
    from azazel_nexus_runtime import mio_socket_client as client
    from azazel_nexus_runtime import runtime_paths
    from azazel_nexus_runtime.mio_route_ledger import RouteLedger
    from azazel_nexus_runtime.mio_router import MioRouter
    from azazel_nexus_runtime.principal import Principal, PrincipalClass

    from azazel_nexus.route_ledger import RouteChain
    from azazel_nexus.sanitizer import PrivacyClass

    root = tmp_path / "root"
    shutil.copytree(FIXTURE, root)
    for directory in (root / STATE, root / STATE / "route", root / CONSENT):
        directory.chmod(0o700)
    monkeypatch.setenv("AZAZEL_ROOT", str(root))
    monkeypatch.setattr(runtime_paths, "ROOT", root)
    monkeypatch.setattr(client.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(client.grp, "getgrnam", lambda _: SimpleNamespace(gr_gid=os.getgid()))
    before = {name: (root / name).read_bytes() for name in FIXTURE_SHA256}
    RouteChain(root / STATE / "route").verify()

    def start():
        router = MioRouter(clock=lambda: "2026-12-02T10:00:00+00:00")
        router.ledger = RouteLedger(runtime_paths.mio_state_dir(), clock=lambda: DAY)
        service = entry.MioEntryService(router=router, clock=lambda: DAY,
                                        wall_clock=lambda: DAY)
        service.local.observe = lambda **_: "local_unavailable"
        service.router.ledger.prepare()
        service.router._record({"event_type": "mio.entry.started"}, reserved=True)
        service.reconcile_capability()
        return service

    service = start()                         # restart on the old ledger
    operator = Principal(1001, 1001, 1, frozenset({PrincipalClass.OPERATOR}))
    seen = {}
    original = service.router.handle

    def spy(**kwargs):
        seen.update(kwargs)
        return original(**kwargs)

    service.router.handle = spy
    reply = service.handle(SimpleNamespace(
        verb=entry.ROUTE_VERB, principal=operator,
        arguments={"privacy_class": PrivacyClass.P0_PUBLIC.value, "deadline_ms": 1000}))
    again = start()                           # and once more on what this build wrote
    return {"root": root, "before": before, "reply": reply, "admission": seen["remote"],
            "service": service, "again": again}


def test_the_old_ledger_is_kept_and_only_appended(upgraded):
    from azazel_nexus.route_ledger import RouteChain

    root, before = upgraded["root"], upgraded["before"]
    now = (root / SEGMENT).read_bytes()
    assert now.startswith(before[SEGMENT]) and len(now) > len(before[SEGMENT])
    RouteChain(root / STATE / "route").verify()
    new = _events(root / SEGMENT)[len(before[SEGMENT].splitlines()):]
    assert new and not any(e["event_type"].startswith("mio.remote.") for e in new)


def test_the_consent_store_is_never_read_or_changed(upgraded):
    root, before = upgraded["root"], upgraded["before"]
    for name in (f"{CONSENT}/opt-in.json", f"{CONSENT}/send.gate"):
        assert (root / name).read_bytes() == before[name]
    assert sorted(p.name for p in (root / CONSENT).iterdir()) == ["opt-in.json", "send.gate"]
    assert not hasattr(upgraded["service"], "consent")


def test_remote_is_never_permitted_whatever_the_old_store_says(upgraded):
    from azazel_nexus.routing import Route

    assert upgraded["admission"].permitted is False
    assert upgraded["reply"]["route"] == Route.DETERMINISTIC_HANDOFF.value
    reading = upgraded["again"].capability()
    assert reading["reasons"]["health"]["remote"] == "unavailable"


@pytest.mark.parametrize("argv", [["status", "--json"], ["status"],
                                  ["--snapshot-reader", "ui", "status", "--json"]])
def test_status_shows_none_of_the_opt_in_history(upgraded, argv):
    from azazel_nexus.cli import main

    out, err = io.StringIO(), io.StringIO()
    try:
        main(argv, out=out, err=err)
    except SystemExit:
        pass
    text = out.getvalue() + err.getvalue()
    assert out.getvalue()
    found = [word for word in RETIRED_TEXT if word in text]
    assert not found, (argv, found)
    if argv[-1] == "--json":
        view = json.loads(out.getvalue())
        operations = view["sections"]["operator_view"]["operations"]
        remote = next(o for o in operations if o["confirmation"] == "remote opt-in")
        # The consent store is not read: the opt-in the old store holds is
        # never offered as given or as an operation to take back.
        assert remote["available"] is False and "not read" in remote["reason"]


def test_the_ui_view_shows_none_of_the_opt_in_history(upgraded, tmp_path):
    from azazel_nexus_runtime import ui_serve
    from test_ui_serve import Harness

    ui = Harness(tmp_path / "h", source=ui_serve.LiveSource())
    try:
        sid, _ = ui.login()
        view = ui.request("GET", "/api/view", headers=[("Cookie", f"azui_session={sid}")])
        assert view.status == 200
        text = view.body.decode("utf-8")
        found = [word for word in RETIRED_TEXT if word in text]
        assert not found, found
    finally:
        ui.close()
