"""An older build's explainer state, written by that build's own writers (PR2b).

`tests/fixtures/pre-pr2b-explain/root` was written by the build before PR2b
(`f406276`) with the pinned M.I.O. wheel: its incident chain, its explanation
ledger (one record carrying a received Full Node Context advisory), its
checkpoint (recent rows with the old `full_node_context` projection and one
pending transition) and its operator and UI snapshots. See `generate.py`
next to it.

This build must accept all of it, show none of the retired Full Node Context
material anywhere (recent rows, the UI's copies, `status`, `/api/view`, the
handoff package for every principal) and leave the ledgers' bytes and the
incident chain exactly as written, through a restart, the replay of the
pending transition and a new transition.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import shutil
from pathlib import Path

import pytest

from azazel_nexus import handoff, runtime_paths
from azazel_nexus.audit import AuditLedger
from azazel_nexus.incident_explain import read_mio_reply, read_record
from azazel_nexus.local_advisory import (
    RETIRED_FAST_ASSISTANCE_KEYS,
    build_options,
    delivered_document,
    read_archived_fast_assistance,
    read_delivered,
    read_fast_assistance,
)

REPO = Path(__file__).resolve().parents[2]
FIXTURE = REPO / "tests" / "fixtures" / "pre-pr2b-explain" / "root"
_spec = importlib.util.spec_from_file_location("example", REPO / "tools" / "build_handoff_example.py")
example = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(example)

INCIDENT = example.INCIDENT
EXPLANATIONS = "var/lib/azazel/incident-explain/explanations/2026-10-29.jsonl"
INCIDENTS = "var/lib/azazel/edge-incidents/2026-10-29.jsonl"
#: What the old build wrote that no display of this build may carry: the keys,
#: the advisory's source-reported text and subject, and the producer's words.
RETIRED_TEXT = (
    '"full_node_context"', "fabric_knowledge_context", "full_node_trace",
    "technique_past_reference", "technique_knowledge", "full_node_context_origin",
    "full_node_context_received_at", "pre-PR2b fact", "host-1.example.com",
    "knowledge-node-1", "source_reported_unverified", "fabric_knowledge_context_response_v1",
    "KNOWLEDGE_CONTEXT_", "full-node", "Full-node", "フルノード", "Full Node",
)
#: The fixture's own digests: a change to it is a change to this evidence.
FIXTURE_SHA256 = {
    "var/lib/azazel/edge-incidents/2026-10-29.jsonl":
        "e9504856cfca00d746b67484f5da7e250c1bdc1bee291d6ac59cd63aab5163b5",
    "var/lib/azazel/incident-explain/cursor.json":
        "a2e335f7afbf549f2eb26d1cc36cc845a132041e63bb7280fe50bf83c2836f85",
    "var/lib/azazel/incident-explain/explanations/2026-10-29.jsonl":
        "17d30f8e24e7e88dd47f4e2296265ca7e88e2cd45a0331ac16ce349077ab457d",
    "var/lib/azazel/run/incident-explain-status/recent.json":
        "8c3b6bcc589a7464f98b5f9a8889787126170231fb42be6e3759cccd92992875",
    "var/lib/azazel/run/incident-explain-status/status.json":
        "053478fc27ae45234b42b9d984fbd771be4fe0515820f92c67ba54f89d42f348",
    "var/lib/azazel/run/ui-read/incident-explain/recent.json":
        "8c3b6bcc589a7464f98b5f9a8889787126170231fb42be6e3759cccd92992875",
    "var/lib/azazel/run/ui-read/incident-explain/status.json":
        "053478fc27ae45234b42b9d984fbd771be4fe0515820f92c67ba54f89d42f348",
}


def _lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _old_received_record() -> dict:
    records = _lines(FIXTURE / EXPLANATIONS)
    received = [r for r in records
                if r["mio"]["fast_assistance"].get("full_node_context_status") == "received"]
    assert len(received) == 1
    return received[0]


def _no_retired_text(text: str, where: str) -> None:
    found = [word for word in RETIRED_TEXT if word in text]
    assert not found, (where, found)


def test_the_fixture_is_the_one_the_old_build_wrote():
    got = {str(p.relative_to(FIXTURE)): hashlib.sha256(p.read_bytes()).hexdigest()
           for p in sorted(FIXTURE.rglob("*")) if p.is_file()}
    assert got == FIXTURE_SHA256
    old = _old_received_record()["mio"]["fast_assistance"]
    assert old["fabric_knowledge_context_advisory"]["snapshot_state"] == "partial"
    recent = json.loads((FIXTURE / "var/lib/azazel/run/ui-read/incident-explain/recent.json").read_text())
    assert recent["incidents"][0]["explanation"]["fast_assistance"]["full_node_context"][
        "full_node_context_status"] == "received"
    assert json.loads((FIXTURE / "var/lib/azazel/incident-explain/cursor.json").read_text())["pending"]


# -- P1: the same old input is accepted from the archive and refused live ------------------


def test_archive_accepts_and_live_refuses_the_same_old_fast_assistance():
    record = _old_received_record()
    fast = record["mio"]["fast_assistance"]
    assert read_archived_fast_assistance(fast) is fast
    with pytest.raises(ValueError):
        read_fast_assistance(fast)
    assert read_record(copy.deepcopy(record), archived=True)["incident_id"] == INCIDENT
    with pytest.raises(ValueError):
        read_record(copy.deepcopy(record))


@pytest.mark.parametrize("key", sorted(RETIRED_FAST_ASSISTANCE_KEYS))
def test_live_reader_refuses_each_retired_key_alone(key):
    fast = copy.deepcopy(_old_received_record()["mio"]["fast_assistance"])
    fast.pop("fabric_knowledge_context_advisory")
    fast["full_node_context_status"] = "not_queried"
    assert read_fast_assistance(copy.deepcopy(fast))["full_node_context_status"] == "not_queried"
    value = {"fabric_knowledge_context_advisory": None,
             "full_node_context_received_at": "2026-10-29T03:15:00Z",
             "full_node_context_origin": "none",
             "technique_knowledge": {}}[key]
    with pytest.raises(ValueError):
        read_fast_assistance({**fast, key: value})


@pytest.mark.parametrize("status", ["received", "timeout", None, "private text"])
def test_live_reader_allows_only_not_queried_or_unavailable(status):
    fast = copy.deepcopy(_old_received_record()["mio"]["fast_assistance"])
    fast.pop("fabric_knowledge_context_advisory")
    for word in ("not_queried", "unavailable"):
        assert read_fast_assistance({**fast, "full_node_context_status": word})
    with pytest.raises(ValueError):
        read_fast_assistance({**fast, "full_node_context_status": status})


def _reply(frame, fast):
    options = build_options(frame)
    body = delivered_document(frame, (), options,
                              {"option_id": "other_suspicious", "kind": "other_suspicious"},
                              list(options), None, "deterministic")
    return {"route": "local", "outcome": "answered", "reason": "local", "ledger_seq": 1,
            **body, "fast_assistance": fast}


def test_live_delivery_boundaries_refuse_an_old_reply():
    frame = {"request_id": "pre-pr2b", "privacy_class": "P2-mission",
             "question": "T1046", "context": []}
    old = _old_received_record()["mio"]["fast_assistance"]
    reply = _reply(frame, old)
    with pytest.raises(ValueError):
        read_delivered(reply)
    with pytest.raises(ValueError):
        read_mio_reply(reply)


# -- P2: restart, replay and a new transition over the old state -------------------------


def _copy_root(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    shutil.copytree(FIXTURE, root)
    return root


def _degraded_fast():
    from azazel_nexus_runtime.mio_fast_degraded import fast_assessment_degraded
    return fast_assessment_degraded("unavailable")


def _explainer(root: Path, clock, replies):
    from azazel_nexus_runtime.incident_explaind import Explainer

    def mio(frame):
        # What this build's entry answers: the deterministic handoff (ADR-0016).
        reply = {"route": "deterministic handoff", "outcome": "refused", "reason": "no provider",
                 "ledger_seq": 1, "reference_status": "unavailable",
                 "fast_assistance": _degraded_fast()}
        replies.append(reply)
        return reply
    return Explainer(
        incidents=root / "var/lib/azazel/edge-incidents",
        state=root / "var/lib/azazel/incident-explain",
        status_path=root / "var/lib/azazel/run/incident-explain-status/status.json",
        clock=lambda: clock[0], monotonic=lambda: clock[0], mio=mio,
        knowledge=lambda ids: (), audit=lambda event: None, guidance=lambda frame: None,
        ui_status_path=runtime_paths.snapshot_path("incident_explain_status", root, reader="ui"),
        ui_recent_path=runtime_paths.snapshot_path("incident_recent", root, reader="ui"))


@pytest.fixture
def upgraded(tmp_path):
    """The old state after this build restarted on it, replayed and explained anew."""
    root = _copy_root(tmp_path)
    before = {name: (root / name).read_bytes() for name in (EXPLANATIONS, INCIDENTS)}
    AuditLedger(root / INCIDENTS).verify()
    clock = [example.OPENED + 300]
    replies = []
    explainer = _explainer(root, clock, replies)
    explainer.prepare()                      # restart on the old checkpoint
    restarted_rows = copy.deepcopy(explainer.recent)
    explainer.poll()                         # reads the old checkpoint; nothing explained yet
    assert not replies and len(explainer.selection.pending) == 1
    clock[0] += 60                           # a restart counts as a full minute of attempts
    explainer.poll()                         # replays the old pending transition
    replayed = len(replies)
    AuditLedger(root / INCIDENTS).append(example.transition(
        "opened", example.OPENED + 310, 1, 3, "throttle",
        "severity_elevated_throttle_reversible", example.DIGESTS[0], example.DIGESTS[0],
        incident_id="inc-5eed0000c0ffee07"))
    clock[0] += 120
    explainer.poll()                         # a new transition
    explainer.checkpoint()
    restarted = _explainer(root, clock, replies)
    restarted.prepare()                      # and a second restart on what this build wrote
    return {"root": root, "before": before, "rows": restarted_rows,
            "replayed": replayed, "explained": len(replies), "again": restarted}


def test_restart_replay_and_new_transition_keep_the_ledgers_as_written(upgraded):
    root, before = upgraded["root"], upgraded["before"]
    assert upgraded["replayed"] == 1 and upgraded["explained"] == 2
    for name, old in before.items():
        now = (root / name).read_bytes()
        assert now.startswith(old), name     # nothing deleted or rewritten
        assert len(now) > len(old), name     # only appended
    AuditLedger(root / INCIDENTS).verify()
    lines = (root / EXPLANATIONS).read_bytes().splitlines(keepends=True)
    old_count = len(before[EXPLANATIONS].splitlines())
    for raw in lines[:old_count]:
        read_record(json.loads(raw), archived=True)
    new = [json.loads(raw) for raw in lines[old_count:]]
    assert [r["incident_id"] for r in new] == [INCIDENT, "inc-5eed0000c0ffee07"]
    for record in new:
        read_record(copy.deepcopy(record))   # the live reader: what this build writes
        fast = record["mio"]["fast_assistance"]
        assert not RETIRED_FAST_ASSISTANCE_KEYS & set(fast)
        assert fast.get("full_node_context_status", "not_queried") in {"not_queried", "unavailable"}


def test_no_display_carries_the_old_full_node_material(upgraded):
    root = upgraded["root"]
    _no_retired_text(json.dumps(upgraded["rows"]), "rows read at restart")
    _no_retired_text(json.dumps(upgraded["again"].recent), "rows after a second restart")
    for name in ("var/lib/azazel/incident-explain/cursor.json",
                 "var/lib/azazel/run/incident-explain-status/recent.json",
                 "var/lib/azazel/run/ui-read/incident-explain/recent.json",
                 "var/lib/azazel/run/incident-explain-status/status.json",
                 "var/lib/azazel/run/ui-read/incident-explain/status.json"):
        _no_retired_text((root / name).read_text(encoding="utf-8"), name)


@pytest.mark.parametrize("principal", ["root", "operator"])
def test_cli_handoff_package_carries_none_of_it(upgraded, principal):
    package = handoff.build_package(INCIDENT, now=example.OPENED + 600, principal=principal,
                                    root=upgraded["root"])
    files = handoff.encode_files(package)
    for name, raw in files.items():
        _no_retired_text(raw.decode("utf-8"), f"{principal}:{name}")
    sources = {s["source"]: s for s in package["sources"]}
    # Read, not refused: the old records still pass the archive reader.
    assert sources["explanation_ledger"]["reason_code"] is None
    assert sources["incident_ledger"]["reason_code"] is None
    assert len(package["ai_assessment"]["explanations"]) >= 2


@pytest.mark.parametrize("argv", [["status", "--json"], ["status"],
                                  ["--snapshot-reader", "ui", "status", "--json"]])
def test_status_read_model_carries_none_of_it(upgraded, monkeypatch, argv):
    from azazel_nexus.cli import main

    monkeypatch.setenv("AZAZEL_ROOT", str(upgraded["root"]))
    out, err = io.StringIO(), io.StringIO()
    try:
        main(argv, out=out, err=err)
    except SystemExit:
        pass
    assert INCIDENT in out.getvalue()        # the incident is shown, without the retired part
    _no_retired_text(out.getvalue() + err.getvalue(), " ".join(argv))


def test_ui_view_and_ui_handoff_carry_none_of_it(upgraded, tmp_path, monkeypatch):
    from azazel_nexus_runtime import ui_serve
    from test_ui_serve import Harness

    monkeypatch.setenv("AZAZEL_ROOT", str(upgraded["root"]))
    ui = Harness(tmp_path / "h", source=ui_serve.LiveSource())
    try:
        ui.clock.now = example.OPENED + 600
        sid, _ = ui.login()
        headers = [("Cookie", f"azui_session={sid}")]
        view = ui.request("GET", "/api/view", headers=headers)
        assert view.status == 200 and INCIDENT.encode() in view.body
        _no_retired_text(view.body.decode("utf-8"), "/api/view")
        package = ui.request("GET", f"/api/handoff/{INCIDENT}", headers=headers)
        assert package.status == 200, package.body
        _no_retired_text(package.body.decode("utf-8"), "/api/handoff (ui)")
        assert package.json()["principal_class"] == "ui"
    finally:
        ui.close()
