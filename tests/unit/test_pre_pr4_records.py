"""An older build's local route records, written by that build's own writers (PR4).

`tests/fixtures/pre-pr4-mio/root` holds what the build before PR4
(`6d0acdf`) wrote with its entry service, router and snapshot writer (see
`generate.py` next to it):

- a route ledger in which two advice requests selected the local route,
  attempted it, recorded the refused attempt and the fallback, and ended in
  the handoff after one AI attempt;
- entryd's operator snapshot and the UI's copy of it (`mio-status/v2`), whose
  local health is `not_admitted`.

ADR-0016 removed the local route. This build must read both without error and
show none of the local route's records in `status` or the UI; restart on that
ledger, keep its bytes and chain (only appending), and record its own reading,
which contacts no provider.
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
FIXTURE = REPO / "tests" / "fixtures" / "pre-pr4-mio" / "root"
STATE = "var/lib/azazel/state/mio"
SEGMENT = f"{STATE}/route/2026-12-03.jsonl"
SNAPSHOT = "var/lib/azazel/run/mio-status/status.json"
UI_COPY = "var/lib/azazel/run/ui-read/mio/status.json"
#: 2026-12-03T10:00:00Z: the fixture's day, so retention never ages it out.
DAY = 1_796_292_000.0
FIXTURE_SHA256 = {
    SNAPSHOT: "60340953aaa0d8f53e74330e2704b2d98c266418cf1a7dd7784e1a567bad7c9b",
    SEGMENT: "730cefb927ced12495af3d159c5fe965c3b45dd3de31c23646704341b4b08122",
    UI_COPY: "60340953aaa0d8f53e74330e2704b2d98c266418cf1a7dd7784e1a567bad7c9b",
}
#: What the older build wrote about the local route. None of it may be shown.
RETIRED_TEXT = ('"route": "local"', "fell back", "no_permitted_fallback",
                "predicted to answer", "mio.route.fallback", "ai_attempts_exhausted")
#: The older build's reading, read as written (its shape did not change).
OLD_READING = {"profile": "LITE", "resource": "core_reserve_unmeasured",
               "health": {"local": "not_admitted"}}
#: This build's reading on the same node: no provider is contacted.
THIS_BUILD = {"profile": "LITE", "resource": "core_reserve_unmeasured",
              "health": {"local": "unavailable"}}


def _events(path: Path) -> list[dict]:
    return [json.loads(line)["event"] for line in path.read_text(encoding="utf-8").splitlines()]


def test_the_fixture_is_the_one_the_old_build_wrote():
    got = {str(p.relative_to(FIXTURE)): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in sorted(FIXTURE.rglob("*")) if p.is_file()}
    assert got == FIXTURE_SHA256
    events = _events(FIXTURE / SEGMENT)
    selected = [e for e in events if e["event_type"] == "mio.route.selected"]
    assert [e["route"] for e in selected] == ["local", "local"]
    handoffs = [e for e in events if e["event_type"] == "mio.route.handoff"]
    assert [(e["cause"], e["ai_attempts"]) for e in handoffs] == [
        ("no_permitted_fallback", 1)] * 2
    assert any(e["event_type"] == "mio.route.fallback" for e in events)
    snapshot = json.loads((FIXTURE / SNAPSHOT).read_text())
    assert snapshot["schema"] == "azazel-nexus/mio-status/v2"
    assert snapshot["reasons"] == OLD_READING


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
def test_status_reads_the_old_records_and_shows_no_local_route(root, reader):
    """Before entryd restarts: the ledger's last record and the snapshot are
    both the old build's, and both are read."""
    argv = (["--snapshot-reader", "ui"] if reader == "ui" else []) + ["status", "--json"]
    out, err = _status(argv)
    _shown_nothing_retired(out + err)
    view = json.loads(out)
    assert view["schema"] == "azazel-nexus/status-view/4"
    if reader == "operator":
        # The route ledger is readable here; its last record is accepted.
        assert view["sections"]["mio"]["reading"]["reasons"] == OLD_READING
    snapshot = view["sections"]["mio_status"]["snapshot"]
    assert snapshot is not None and snapshot["recorded"] is True
    assert snapshot["reasons"] == OLD_READING
    # Whatever the older build recorded, the provider is this build's: none.
    provider = view["sections"]["operator_view"]["provider"]
    assert provider == {"state": "unavailable", "reason_codes": ["no_provider_in_build"]}
    text, err = _status((["--snapshot-reader", "ui"] if reader == "ui" else []) + ["status"])
    _shown_nothing_retired(text + err)


def test_the_ui_view_shows_no_local_route(root, tmp_path):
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

    from azazel_nexus.mio_profile import MioProfile

    router = MioRouter(clock=lambda: "2026-12-03T10:00:00+00:00")
    router.ledger = RouteLedger(runtime_paths.mio_state_dir(), clock=lambda: DAY)
    service = entry.MioEntryService(router=router, clock=lambda: DAY, wall_clock=lambda: DAY,
                                    profile_reader=lambda: MioProfile.LOCAL_ONLY)
    service.router.ledger.prepare()
    service.router._record({"event_type": "mio.entry.started"}, reserved=True)
    return service


def test_entryd_restarts_on_the_old_ledger_and_contacts_no_provider(root, monkeypatch):
    from azazel_nexus_runtime import mio_entryd as entry
    from azazel_nexus_runtime import mio_socket_client as client
    from azazel_nexus_runtime.principal import Principal, PrincipalClass

    from azazel_nexus.route_ledger import RouteChain
    from azazel_nexus.sanitizer import PrivacyClass

    monkeypatch.setattr(client, "_exchange",
                        lambda *a, **k: pytest.fail("a provider socket was contacted"))
    before = (root / SEGMENT).read_bytes()
    service = _start()
    # Restored as written.
    assert service._last_capability["reasons"] == OLD_READING
    service.reconcile_capability()
    operator = Principal(1001, 1001, 1, frozenset({PrincipalClass.OPERATOR}))
    reply = service.handle(SimpleNamespace(
        verb=entry.ROUTE_VERB, principal=operator,
        arguments={"privacy_class": PrivacyClass.P0_PUBLIC.value, "deadline_ms": 1000}))
    assert reply["route"] == "deterministic handoff"
    again = _start()                          # and once more on what this build wrote
    again.reconcile_capability()

    now = (root / SEGMENT).read_bytes()
    assert now.startswith(before) and len(now) > len(before)
    RouteChain(root / STATE / "route").verify()
    new = _events(root / SEGMENT)[len(before.splitlines()):]
    transitions = [e for e in new if e["event_type"] == "mio.capability.transition"]
    # One change: the old reading to this build's. The restart after it is no change.
    assert [e["reasons"] for e in transitions] == [THIS_BUILD]
    assert again._last_capability == {"state": "CORE", "reasons": THIS_BUILD}
    selected = [e for e in new if e["event_type"] == "mio.route.selected"]
    assert [e["route"] for e in selected] == ["deterministic handoff"]
    for event in new:
        _shown_nothing_retired(json.dumps(event, separators=(", ", ": ")))


def test_status_after_the_restart_reads_this_builds_record(root):
    service = _start()
    service.reconcile_capability()
    out, err = _status(["status", "--json"])
    _shown_nothing_retired(out + err)
    reading = json.loads(out)["sections"]["mio"]["reading"]
    assert reading["reasons"] == THIS_BUILD
