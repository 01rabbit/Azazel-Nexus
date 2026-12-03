"""An older build's local-route explanations are accepted and not shown (ADR-0016).

`tests/fixtures/pre-pr4-mio/explanations.jsonl` and `recent.json` were
written by the build before PR4 (`6d0acdf`) with its own record reader and
recent-incident writer (`generate_explanations.py` next to them): three
local-route answers for the handoff example's incident, one per delivery
(model, embedding, keyword), each with the generation method and model
identity that build recorded, and the recent row it showed for them.

This build reads them and shows none of them: not the answer, its route, its
label or its generation metadata, in `status`, the UI or the handoff package
of any principal, through the explanation ledger or the recent snapshot. The
rows say `retired_local_route` instead. The ledger keeps its bytes.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from azazel_nexus import handoff, runtime_paths
from azazel_nexus.incident_explain import read_recent_incidents, read_record
from test_handoff import example

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pre-pr4-mio"
FIXTURE_SHA256 = {
    "explanations.jsonl": "8396b496a0c886c08aa875f56b87c9fe8b3cd8b81a9d65f5b65935ec359b75d4",
    "recent.json": "99fec4ebfbfcb71351768e5b5a7418f6bee11cb9f19c36310c3f77e5601a3e1d",
}
LEDGER = "var/lib/azazel/incident-explain/explanations/2026-10-29.jsonl"
RECENT = "var/lib/azazel/run/incident-explain-status/recent.json"
#: What the older build recorded about the local answers. None of it may be shown.
#: (The read model's fixed table of content labels still names the
#: `ai_advice` kind, which an older record can carry; a label shown on a row
#: is `[AI advice (local model)]`.)
RETIRED_TEXT = ("Candidates from local lightweight inference", "ローカル埋め込み照合",
                "決定論的な照合による候補", "local_model_inference", "embedding_matching",
                "deterministic_keyword_matching", "model-a1", "[AI advice",
                '"content_kind": "ai_advice"', '"content_kind":"ai_advice"',
                '"route": "local"', '"route":"local"', '"local_route_answered": true',
                '"local_route_answered":true', '"labelled_ai_output": true',
                '"labelled_ai_output":true')


def _old_records():
    return [json.loads(line) for line in
            (FIXTURE / "explanations.jsonl").read_text(encoding="utf-8").splitlines()]


def _old_recent():
    return json.loads((FIXTURE / "recent.json").read_text(encoding="utf-8"))


def test_the_fixture_is_the_one_the_old_build_wrote():
    got = {name: hashlib.sha256((FIXTURE / name).read_bytes()).hexdigest()
           for name in FIXTURE_SHA256}
    assert got == FIXTURE_SHA256
    records = _old_records()
    assert [r["mio"]["route"] for r in records] == ["local"] * 3
    assert [r["mio"]["provenance"]["method"] for r in records] == [
        "deterministic_keyword_matching", "embedding_matching", "local_model_inference"]
    row = _old_recent()["incidents"][0]["explanation"]
    assert (row["state"], row["route"], row["content_kind"]) == ("explained", "local", "ai_advice")
    assert row["summary"].startswith("Candidates from local lightweight inference")


def test_this_build_reads_the_records_as_written():
    for record in _old_records():
        assert read_record(json.loads(json.dumps(record))) == record


def test_the_strict_recent_reader_retires_the_row():
    raw = (FIXTURE / "recent.json").read_bytes()
    recent = read_recent_incidents(raw)
    assert recent is not None
    e = recent["incidents"][0]["explanation"]
    assert (e["state"], e["route"], e["outcome"], e["summary"], e["content_kind"]) == (
        "unavailable", "unavailable", "unavailable", "", "none")
    assert e["failure_codes"] == ["retired_local_route"]
    # Retiring is idempotent: the retired row reads back as itself.
    again = read_recent_incidents(json.dumps(recent).encode())
    assert again == recent


def _root(tmp_path, *, ledger=True):
    root = tmp_path / "root"
    root.mkdir()
    example.build_fixture(root)
    ledger_path = root / LEDGER
    for old in ledger_path.parent.glob("*.jsonl"):
        old.unlink()
    shutil.copyfile(FIXTURE / "explanations.jsonl", ledger_path)
    shutil.copyfile(FIXTURE / "recent.json", root / RECENT)
    if not ledger:
        # The recent fallback: neither ledger is readable.
        for leaf in ("edge-incidents", "incident-explain/explanations"):
            for segment in (root / "var/lib/azazel" / leaf).glob("*.jsonl"):
                segment.unlink()
    # The UI reads its own copies, as the snapshot writers leave them.
    for leaf in runtime_paths.UI_COPIES:
        src = runtime_paths.snapshot_path(leaf, root)
        if src.is_file():
            dst = runtime_paths.snapshot_path(leaf, root, reader="ui")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(src, dst)
    return root


def _package(root, principal, monkeypatch):
    if principal == "ui":
        monkeypatch.setenv("AZAZEL_ROOT", str(root))
        return handoff.build_package(example.INCIDENT, now=example.GENERATED,
                                     principal="ui", root=None)
    return handoff.build_package(example.INCIDENT, now=example.GENERATED,
                                 principal=principal, root=root)


def _assert_not_shown(text):
    for mark in RETIRED_TEXT:
        assert mark not in text, mark


@pytest.mark.parametrize("principal", ["root", "operator", "ui"])
@pytest.mark.parametrize("ledger", [True, False], ids=["ledger", "recent_fallback"])
def test_no_handoff_package_shows_an_older_local_answer(tmp_path, monkeypatch, principal,
                                                        ledger):
    root = _root(tmp_path, ledger=ledger)
    before = (root / LEDGER).read_bytes() if ledger else None
    p = _package(root, principal, monkeypatch)
    files = handoff.encode_files(p)
    _assert_not_shown("".join(v.decode("utf-8") for v in files.values()))
    ai = p["ai_assessment"]
    assert ai["explanations"], (principal, ai["source"], ai["status"])
    for item in ai["explanations"]:
        assert item["route"] in ("unavailable", "deterministic handoff")
        assert item["labelled_ai_output"] is False and item["local_route_answered"] is False
        assert item["text"] is None and item["generation_method"] == "not_recorded"
        assert "retired_local_route" in item["failure_codes"]
    # root and operator read the ledger when it is there; the UI reads only
    # its copy of the recent snapshot.
    expected = "explanation_ledger" if ledger and principal != "ui" else "recent_snapshot"
    assert ai["source"] == expected
    if expected == "explanation_ledger":
        assert len(ai["explanations"]) == 3
        # The model is named in the ledger; the package says only that.
        assert ai["model_identity"]["reason_code"] == "model_identity_not_included_in_package"
    if ledger:
        assert (root / LEDGER).read_bytes() == before  # kept as written
    assert "retired_local_route" in "".join(v.decode("utf-8") for v in files.values())


def _status(tmp_path, monkeypatch, *, json_flag):
    import test_status_view as sv
    from azazel_nexus import runtime_paths as paths

    def scene(tmp_path, monkeypatch):
        options = sv._loop(tmp_path, monkeypatch)
        recent = _old_recent()
        # Kept as written but for the time it was written, so it reads as
        # fresh at the scene's clock.
        recent["written_at"] = sv.NOW - 2
        paths.incident_recent_path().write_text(json.dumps(recent), encoding="utf-8")
        return options

    monkeypatch.setitem(sv.SCENARIOS, "pre-pr4-local", scene)
    code, out, _ = sv.run_scenario("pre-pr4-local", tmp_path, monkeypatch, json_flag=json_flag)
    assert code == 0
    return out


def test_status_text_does_not_show_an_older_local_answer(tmp_path, monkeypatch):
    out = _status(tmp_path, monkeypatch, json_flag=False)
    _assert_not_shown(out)
    assert example.INCIDENT in out and "retired_local_route" in out


def test_status_read_model_and_the_ui_do_not_show_an_older_local_answer(tmp_path, monkeypatch):
    from azazel_nexus import ui_model

    out = _status(tmp_path, monkeypatch, json_flag=True)
    _assert_not_shown(out)
    view = json.loads(out)
    rows = view["sections"]["edge_loop"]["recent"]["snapshot"]["incidents"]
    (row,) = [r for r in rows if r["incident_id"] == example.INCIDENT]
    e = row["explanation"]
    assert (e["state"], e["route"], e["content_kind"]) == ("unavailable", "unavailable", "none")
    assert e["failure_codes"] == ["retired_local_route"]
    served = ui_model.browser_json(ui_model.project(view, origin={"kind": "test"}, served_at="t"))
    _assert_not_shown(served.decode("utf-8"))
