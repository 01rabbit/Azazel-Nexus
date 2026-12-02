"""An older build's remote opt-in state, written by that build's own writers (PR3).

`tests/fixtures/pre-pr3-mio/` holds three roots the build before PR3
(`bd70a5a`) wrote with its entry service, around ordinary route requests:

- `root`: the four remote prerequisites set, the grant confirmed, withdrawn,
  and one prerequisite set again (the store reads `incomplete`);
- `root-granted`: the grant confirmed and still in force (`granted`);
- `root-unrecorded`: the grant withdrawn and the process stopped between the
  store's commit and the ledger's `mio.remote.opt_in.withdrawn` row (the
  store reads `withdrawn`, the ledger has no row for it, #471).

See `generate.py` next to them.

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
FIXTURES = REPO / "tests" / "fixtures" / "pre-pr3-mio"
FIXTURE = FIXTURES / "root"
ROOTS = ("root", "root-granted", "root-unrecorded")
#: What each old store says; this build reads none of them.
STORE_STATUS = {"root": "incomplete", "root-granted": "granted", "root-unrecorded": "withdrawn"}
STATE = "var/lib/azazel/state/mio"
SEGMENT = f"{STATE}/route/2026-12-02.jsonl"
CONSENT = f"{STATE}/remote-consent"
#: 2026-12-02T10:00:00Z: the fixture's day, so retention never ages it out.
DAY = 1_796_205_600.0
FIXTURE_SHA256 = {
    "root": {
        f"{CONSENT}/opt-in.json": "959ccf2e20971c3df2307539d18da6235ec0745c689bfd0ed6380214e3855dd5",
        f"{CONSENT}/send.gate": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        SEGMENT: "9c6e9c65f8087f77e6adf54dec0ff016c4c909818e6f8e457da08447732399a6",
    },
    "root-granted": {
        f"{CONSENT}/opt-in.json": "bd5826b6f71ae7d0bea4580ea88e7302d354b9f67222dadd87fb23abd3680455",
        f"{CONSENT}/send.gate": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        SEGMENT: "332bb264a80058583a5ea251bd1a5ce58392bb57a2a38be9d279605b29f39cec",
    },
    "root-unrecorded": {
        f"{CONSENT}/opt-in.json": "44846c712c126dbc6edf351c7670d232a268900b3130e04f8b3be1d4c42a2aa8",
        f"{CONSENT}/send.gate": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        SEGMENT: "060c232fef28432124c6619849219d679f25a2682e9eb8e64175a8600ebb0c8c",
    },
}
#: Nothing of the old opt-in history may be shown: its rows, its store, its
#: operator. Since PR3b the operator view has no remote opt-in confirmation
#: either, so no text of this build names it.
RETIRED_TEXT = ("opt_in.set", "opt_in.withdrawn", "opt_in.not_committed", "remote-consent",
                "uid:1001", "operator_request", "mio-remote-opt-in")


def _events(path: Path) -> list[dict]:
    return [json.loads(line).get("event", json.loads(line))
            for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("name", ROOTS)
def test_the_fixture_is_the_one_the_old_build_wrote(name):
    root = FIXTURES / name
    got = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in sorted(root.rglob("*")) if p.is_file()}
    assert got == FIXTURE_SHA256[name]
    kinds = {e.get("event_type") for e in _events(root / SEGMENT)}
    assert {"mio.remote.opt_in.set", "mio.remote.opt_in"} <= kinds
    # The withdrawal's row is there except where the old process stopped first.
    assert ("mio.remote.opt_in.withdrawn" in kinds) is (name == "root")
    store = json.loads((root / CONSENT / "opt-in.json").read_text())
    assert (store["withdrawn"] is not None) is (STORE_STATUS[name] == "withdrawn")
    if name == "root-granted":
        assert len(store["granted"]) == 4 and store["withdrawn"] is None


@pytest.fixture(params=ROOTS)
def upgraded(request, tmp_path, monkeypatch):
    from azazel_nexus_runtime import mio_entryd as entry
    from azazel_nexus_runtime import mio_socket_client as client
    from azazel_nexus_runtime import runtime_paths
    from azazel_nexus_runtime.mio_route_ledger import RouteLedger
    from azazel_nexus_runtime.mio_router import MioRouter
    from azazel_nexus_runtime.principal import Principal, PrincipalClass

    from azazel_nexus.route_ledger import RouteChain
    from azazel_nexus.sanitizer import PrivacyClass

    name = request.param
    root = tmp_path / "root"
    shutil.copytree(FIXTURES / name, root)
    for directory in (root / STATE, root / STATE / "route", root / CONSENT):
        directory.chmod(0o700)
    monkeypatch.setenv("AZAZEL_ROOT", str(root))
    monkeypatch.setattr(runtime_paths, "ROOT", root)
    monkeypatch.setattr(client.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(client.grp, "getgrnam", lambda _: SimpleNamespace(gr_gid=os.getgid()))
    before = {path: (root / path).read_bytes() for path in FIXTURE_SHA256[name]}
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
    return {"name": name, "root": root, "before": before, "reply": reply,
            "arguments": seen, "service": service, "again": again}


def test_the_old_ledger_is_kept_and_only_appended(upgraded):
    from azazel_nexus.route_ledger import RouteChain

    root, before = upgraded["root"], upgraded["before"]
    now = (root / SEGMENT).read_bytes()
    assert now.startswith(before[SEGMENT]) and len(now) > len(before[SEGMENT])
    RouteChain(root / STATE / "route").verify()
    new = _events(root / SEGMENT)[len(before[SEGMENT].splitlines()):]
    assert new and not any(e["event_type"].startswith("mio.remote.") for e in new)
    # No late record either: this build does not recover a withdrawal the old
    # process committed and did not record (ADR-0014, "Older records").
    for event in new:
        late = event.get("late_event")
        assert not (isinstance(late, dict)
                    and str(late.get("event_type", "")).startswith("mio.remote.")), event
        assert "recovered_from" not in event


def test_the_consent_store_is_never_read_or_changed(upgraded):
    root, before = upgraded["root"], upgraded["before"]
    for name in (f"{CONSENT}/opt-in.json", f"{CONSENT}/send.gate"):
        assert (root / name).read_bytes() == before[name]
    assert sorted(p.name for p in (root / CONSENT).iterdir()) == ["opt-in.json", "send.gate"]
    assert not hasattr(upgraded["service"], "consent")


def test_remote_is_never_permitted_whatever_the_old_store_says(upgraded):
    from azazel_nexus.routing import Route

    # No remote admission is passed at all (PR3b), and even the store that
    # still holds a grant in force sends nothing: no remote candidate is
    # permitted, or even considered, in any recorded selection.
    assert not any("remote" in name for name in upgraded["arguments"])
    selected = [e for e in _events(upgraded["root"] / SEGMENT)[
        len(upgraded["before"][SEGMENT].splitlines()):]
        if e["event_type"] == "mio.route.selected"]
    assert selected and all("remote" not in e["permitted"] for e in selected)
    assert all(c["candidate"] != "remote" for e in selected for c in e["candidates"])
    assert upgraded["reply"]["route"] == Route.DETERMINISTIC_HANDOFF.value
    reading = upgraded["again"].capability()
    assert reading["reasons"]["health"] == {"local": "unavailable"}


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
        # The consent store is not read, and since PR3b there is no remote
        # opt-in operation to offer or take back at all.
        assert all("remote" not in o["confirmation"] for o in operations)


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


@pytest.mark.parametrize("name", ROOTS)
def test_no_handoff_for_any_principal_carries_the_opt_in_history(name, tmp_path, monkeypatch):
    """The handoff never reads the route ledger or the store. Checked on a node
    that also has an incident to hand off (the PR2b fixture's), so a package is
    actually built for each principal."""
    from azazel_nexus import handoff
    from azazel_nexus_runtime import ui_serve
    from test_ui_serve import Harness

    incident_root = REPO / "tests" / "fixtures" / "pre-pr2b-explain" / "root"
    root = tmp_path / "root"
    shutil.copytree(incident_root, root)
    shutil.copytree(FIXTURES / name / STATE, root / STATE, dirs_exist_ok=True)
    incident = "inc-5eed0000c0ffee01"
    generated = 1_793_243_640.0 + 600
    for principal in ("root", "operator"):
        package = handoff.build_package(incident, now=generated, principal=principal, root=root)
        for file_name, raw in handoff.encode_files(package).items():
            text = raw.decode("utf-8")
            found = [word for word in RETIRED_TEXT if word in text]
            assert not found, (name, principal, file_name, found)
    monkeypatch.setenv("AZAZEL_ROOT", str(root))
    ui = Harness(tmp_path / "h", source=ui_serve.LiveSource())
    try:
        ui.clock.now = generated
        sid, _ = ui.login()
        reply = ui.request("GET", f"/api/handoff/{incident}",
                           headers=[("Cookie", f"azui_session={sid}")])
        assert reply.status == 200, reply.body
        assert reply.json()["principal_class"] == "ui"
        text = reply.body.decode("utf-8")
        found = [word for word in RETIRED_TEXT if word in text]
        assert not found, (name, "ui", found)
    finally:
        ui.close()
