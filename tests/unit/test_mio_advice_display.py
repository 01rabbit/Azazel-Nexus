"""ADR-0030 slice 2: the advice ledger's reader and retention, the status
snapshot, ADR-0022's value check, and the advice shown by `status` and the
console -- advice only, never reaching Edge or enforcement.

The ledger and snapshot tests build advice events by hand in the shape
`mio_advice.read_advice_event` accepts, so they run without the pinned
Fabric and azazel-mio; `test_mio_advice.py` covers the unit end to end.
"""
from __future__ import annotations

import ast
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from azazel_nexus import mio_advice
from azazel_nexus.audit import AuditLedger
from azazel_nexus.mio_advice import (
    DISPLAY_LABEL_MODEL, DISPLAY_LABEL_NONE, EDGE_NOTICE, read_advice_event,
    read_status_snapshot, status_snapshot, unverified_values, values_in,
)
from azazel_nexus.mio_advice_ledger import (
    BOUNDARY, LEGACY, RETENTION_DAYS, SEGMENTS, AdviceLedgerRefused, all_segments, read_ledger,
)
from azazel_nexus_runtime.mio_advice_store import AdviceLedgerFull, AdviceStore

REPO = Path(__file__).resolve().parents[2]
DAY = 86400
T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc).timestamp()
DIGEST = "d" * 64


# -- fixtures: events in the shapes the unit writes --------------------------


def advice_event(incident="inc-00000000000000a1", *, model=False, hypotheses=None,
                 gaps=None, checks=None, knowledge=("T1059",), knowledge_text="",
                 edge_would="isolate", generated_at="2026-09-21T04:00:58Z") -> dict:
    """One `mio.advice` event as the unit writes it, built without Fabric."""
    hypotheses = ["Repeated connection attempts may be a scan of exposed services."] \
        if hypotheses is None else hypotheses
    gaps = ["probe schedule", "Whether Edge carried out its decision"] if gaps is None else gaps
    checks = ["Review the incident's events in the console."] if checks is None else checks
    claims = [{"claim_id": f"{incident}:edge", "source": "deterministic_core",
               "statement": f"Edge would {edge_would}; policy_reason=other"}]
    claims += [{"claim_id": f"{incident}:knowledge:{t}", "source": "knowledge_advisory",
                "statement": f"{t} Command and Scripting Interpreter{knowledge_text}"}
               for t in knowledge]
    record = {"authority": "advisory_only", "executable": False, "may_request_followup": False,
              "contains_links": False, "claim_set": {"claims": claims}}
    route = ({"requested": "local", "used": "local", "model": "qwen3.5:2b",
              "model_digest": DIGEST, "fallback_reason": None} if model else
             {"requested": "none", "used": "none", "model": None, "model_digest": None,
              "fallback_reason": "no_model_pins"})
    event = {
        "event_type": "mio.advice", "schema": mio_advice.SCHEMA, "incident_id": incident,
        "label": "advice-only", "authority": "none",
        "display_label": DISPLAY_LABEL_MODEL if model else DISPLAY_LABEL_NONE,
        "notice": EDGE_NOTICE, "route": route, "edge_would": edge_would,
        "policy_reason": "other", "knowledge_state": "available",
        "hypotheses": [{"statement": h, "missing_evidence": []} for h in hypotheses],
        "evidence_gaps": gaps, "recommendations": checks,
        "fabric": {"situation_frame": {"schema_version": "mio-situation-frame/v0.1",
                                       "digest": "1" * 64},
                   "advisory_result": {"schema_version": "mio-advisory-result/v0.1",
                                       "digest": "2" * 64, "record": record}},
        "generated_at": generated_at,
    }
    return read_advice_event(event)


def admission(incident="inc-00000000000000a1") -> dict:
    return {"event_type": "loop.record", "record_class": "edge.incident_claim", "admitted": True,
            "reason": "", "schema_version": "mio-claim/v0.1", "digest": "3" * 64,
            "destination": "mio_advice_ledger", "incident_ref": f"{incident}:edge"}


def snapshot_bytes(events, *, written_at, pins="absent", fabric="available") -> bytes:
    value = status_snapshot(events, written_at=written_at, pins=pins, fabric=fabric,
                            ledger={"retention_days": 30, "retention_bytes": 64 << 20,
                                    "head_sequence": 7, "segments": 1})
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"


class Clock:
    def __init__(self, wall=T0):
        self.wall, self.elapsed = wall, 1000.0

    def advance(self, seconds):
        self.wall += seconds
        self.elapsed += seconds


def store(tmp_path, clock=None, **bounds) -> AdviceStore:
    clock = clock or Clock()
    value = AdviceStore(tmp_path / "state", clock=lambda: clock.wall,
                        monotonic=lambda: clock.elapsed, **bounds)
    value.open()
    return value


# -- the ledger: one chain through daily segments -------------------------------


def test_segments_carry_one_chain_and_the_reader_returns_every_advice(tmp_path):
    clock = Clock()
    ledger = store(tmp_path, clock)
    ledger.append(admission())
    ledger.append(advice_event())
    clock.advance(DAY)
    ledger.append(advice_event("inc-00000000000000b2"))
    reading = read_ledger(tmp_path / "state", require_terminated=True)
    assert reading.head[0] == 3 and reading.segments == 2
    assert [e["incident_id"] for e in reading.advice] == ["inc-00000000000000a1",
                                                          "inc-00000000000000b2"]
    assert reading.seen == {"inc-00000000000000a1", "inc-00000000000000b2"}


def test_a_segment_deleted_from_the_middle_is_a_break(tmp_path):
    clock = Clock()
    ledger = store(tmp_path, clock)
    for _ in range(3):
        ledger.append(admission())
        clock.advance(DAY)
    middle = all_segments(tmp_path / "state")[1]
    middle.unlink()
    with pytest.raises(AdviceLedgerRefused):
        read_ledger(tmp_path / "state")


def test_an_edited_event_is_refused(tmp_path):
    ledger = store(tmp_path)
    ledger.append(advice_event())
    (path,) = all_segments(tmp_path / "state")
    line = json.loads(path.read_text())
    line["event"]["authority"] = "edge"
    path.write_text(json.dumps(line) + "\n")
    with pytest.raises(AdviceLedgerRefused):
        read_ledger(tmp_path / "state")


@pytest.mark.parametrize("event", [
    {"event_type": "edge.block", "incident_id": "inc-00000000000000a1"},
    {**admission(), "admitted": True, "destination": "edge"},
    {**admission(), "extra": 1},
    {"event_type": "mio.advice.refused", "incident_id": "inc-00000000000000a1",
     "reason": "contained", "authority": "none", "generated_at": "2026-09-21T04:00:58Z"},
    {"event_type": "mio.advice.refused", "incident_id": "inc-00000000000000a1",
     "reason": "mio_unavailable", "authority": "edge", "generated_at": "2026-09-21T04:00:58Z"},
])
def test_an_event_this_build_does_not_write_is_refused_even_on_a_good_chain(tmp_path, event):
    path = tmp_path / "state" / SEGMENTS / "2026-12-01.jsonl"
    AuditLedger(path).append(event)
    with pytest.raises(AdviceLedgerRefused):
        read_ledger(tmp_path / "state")


def test_an_unknown_advice_schema_is_refused(tmp_path):
    event = {**advice_event(), "schema": "azazel-nexus/mio-advice/v2"}
    AuditLedger(tmp_path / "state" / SEGMENTS / "2026-12-01.jsonl").append(event)
    with pytest.raises(AdviceLedgerRefused):
        read_ledger(tmp_path / "state")


def test_an_oversized_segment_is_refused_before_it_is_read(tmp_path, monkeypatch):
    from azazel_nexus import mio_advice_ledger

    ledger = store(tmp_path)
    ledger.append(advice_event())
    monkeypatch.setattr(mio_advice_ledger, "SEGMENT_BYTES", 100)
    with pytest.raises(AdviceLedgerRefused, match="oversized"):
        read_ledger(tmp_path / "state")


def test_retention_retires_segments_older_than_thirty_days_and_keeps_the_chain(tmp_path):
    clock = Clock()
    ledger = store(tmp_path, clock)
    ledger.append(advice_event())
    for day in range(RETENTION_DAYS + 2):
        clock.advance(DAY)
        ledger.append(admission())
    names = [p.name for p in all_segments(tmp_path / "state")]
    assert "2026-12-01.jsonl" not in names and len(names) == RETENTION_DAYS + 1
    boundary = json.loads((tmp_path / "state" / SEGMENTS / BOUNDARY).read_text())
    assert boundary["oldest"] == names[0]
    reading = read_ledger(tmp_path / "state")
    assert reading.advice == [] and reading.head[0] == RETENTION_DAYS + 3


def test_retention_by_bytes_retires_the_oldest_but_never_the_newest(tmp_path):
    clock = Clock()
    size = len(json.dumps(advice_event())) + 300
    ledger = store(tmp_path, clock, max_bytes=2 * size)
    for _ in range(4):
        ledger.append(advice_event())
        clock.advance(DAY)
    assert len(all_segments(tmp_path / "state")) == 2
    read_ledger(tmp_path / "state")


def test_a_forward_clock_jump_cannot_age_out_the_ledger(tmp_path):
    clock = Clock()
    ledger = store(tmp_path, clock)
    ledger.append(advice_event())
    clock.wall += 400 * DAY  # the wall clock jumps; no real time passed
    ledger.append(admission())
    assert "2026-12-01.jsonl" in [p.name for p in all_segments(tmp_path / "state")]
    assert len(read_ledger(tmp_path / "state").advice) == 1


def test_a_full_segment_writes_nothing(tmp_path):
    ledger = store(tmp_path, segment_bytes=1024)
    ledger.append(admission())
    before = [p.read_bytes() for p in all_segments(tmp_path / "state")]
    with pytest.raises(AdviceLedgerFull):
        ledger.append(advice_event())
    assert [p.read_bytes() for p in all_segments(tmp_path / "state")] == before


def test_a_boundary_in_another_shape_is_refused(tmp_path):
    clock = Clock()
    ledger = store(tmp_path, clock, days=1)
    for _ in range(3):
        ledger.append(admission())
        clock.advance(DAY)
    path = tmp_path / "state" / SEGMENTS / BOUNDARY
    value = json.loads(path.read_text())
    path.write_text(json.dumps({**value, "legacy": {"state": "legacy_unverified", "sequence": 0,
                                                     "hash": "0" * 64, "size": 0}}))
    with pytest.raises(AdviceLedgerRefused):
        read_ledger(tmp_path / "state")


def test_slice_ones_single_file_is_read_kept_and_never_written(tmp_path):
    legacy = tmp_path / "state" / LEGACY
    old = AuditLedger(legacy, private=True)
    old.append(admission())
    old.append(advice_event())
    before = legacy.read_bytes()
    ledger = store(tmp_path)
    ledger.append(advice_event("inc-00000000000000b2"))
    reading = read_ledger(tmp_path / "state")
    assert reading.legacy and [e["incident_id"] for e in reading.advice] == [
        "inc-00000000000000a1", "inc-00000000000000b2"]
    assert legacy.read_bytes() == before


# -- ADR-0022's value check -----------------------------------------------------


@pytest.mark.parametrize("text,found", [
    ("Check port 18081 and 22/tcp", [("port", "18081"), ("port", "22")]),
    ("ポート 8080 と 443番ポート", [("port", "8080"), ("port", "443")]),
    ("from 192.0.2.10:4444", [("address", "192.0.2.10"), ("port", "4444")]),
    ("talks to 2001:db8::1", [("address", "2001:db8::1")]),
    ("T1059 at severity 3, 12 events", []),
])
def test_ports_and_addresses_are_found_as_written(text, found):
    assert values_in(text) == found


def test_values_the_input_does_not_carry_are_listed_and_the_text_is_unchanged():
    event = advice_event(checks=["Look at port 18081 and 198.51.100.7.", "Check port 22."],
                         knowledge_text=" (often over port 22)")
    assert unverified_values(event) == [
        {"kind": "port", "value": "18081", "reason": "not_in_advice_input"},
        {"kind": "address", "value": "198.51.100.7", "reason": "not_in_advice_input"}]
    assert event["recommendations"][0] == "Look at port 18081 and 198.51.100.7."


def test_a_real_row_carries_no_value_so_every_port_is_listed():
    event = advice_event(hypotheses=["A scan of 445/tcp."], knowledge=())
    assert [f["value"] for f in unverified_values(event)] == ["445"]


# -- the status snapshot ---------------------------------------------------------


def test_the_snapshot_keeps_the_newest_advice_per_incident_newest_first():
    events = [advice_event("inc-00000000000000a1"), advice_event("inc-00000000000000b2", model=True),
              advice_event("inc-00000000000000a1", generated_at="2026-09-21T04:00:59Z")]
    value = read_status_snapshot(snapshot_bytes(events, written_at=T0))
    assert [a["incident_id"] for a in value["advice"]] == ["inc-00000000000000a1",
                                                           "inc-00000000000000b2"]
    first, second = value["advice"]
    assert (first["kind"], first["display_label"], first["fallback_reason"]) == (
        "deterministic", DISPLAY_LABEL_NONE, "no_model_pins")
    assert (second["kind"], second["model"], second["model_digest"]) == ("model", "qwen3.5:2b", DIGEST)
    assert first["knowledge_techniques"] == ["T1059"]
    assert (value["label"], value["authority"], value["notice"]) == ("advice-only", "none", EDGE_NOTICE)


def _mutate(raw: bytes, change) -> bytes:
    value = json.loads(raw)
    change(value)
    return json.dumps(value).encode()


@pytest.mark.parametrize("change", [
    lambda v: v.update(schema="azazel-nexus/mio-advice-status/v1"),
    lambda v: v.update(authority="edge"),
    lambda v: v.update(label="decision"),
    lambda v: v.update(extra=1),
    lambda v: v.update(model_pins="maybe"),
    lambda v: v["advice"][0].update(kind="model"),
    lambda v: v["advice"][0].update(fallback_reason="because"),
    lambda v: v["advice"][0].update(display_label="contained"),
    lambda v: v["advice"][0].update(recommendations=["line\u0007bell"]),
    lambda v: v["advice"][0].update(hypotheses=["x" * 400]),
    lambda v: v["advice"][0].update(unverified_values=[{"kind": "port", "value": "rm -rf",
                                                        "reason": "not_in_advice_input"}]),
    lambda v: v["advice"][0].update(knowledge_techniques=["../etc"]),
    lambda v: v["advice"].append(dict(v["advice"][0])),
    lambda v: v["retention"].update(head_sequence=-1),
    lambda v: v.update(written_at="now"),
])
def test_the_snapshot_reader_refuses_anything_outside_its_shape(change):
    raw = snapshot_bytes([advice_event()], written_at=T0)
    assert read_status_snapshot(raw) is not None
    assert read_status_snapshot(_mutate(raw, change)) is None


def test_an_oversized_snapshot_is_refused():
    raw = snapshot_bytes([advice_event()], written_at=T0)
    assert read_status_snapshot(raw + b" " * mio_advice.STATUS_BYTES) is None


def test_eight_full_entries_fit_the_snapshot_bound():
    long = "あ" * mio_advice.MAX_ITEM_CHARS
    events = [advice_event(f"inc-00000000000000{n:02x}", hypotheses=[long] * 4,
                           gaps=["い" * 160] * 12, checks=[long] * 6) for n in range(8)]
    raw = snapshot_bytes(events, written_at=T0)
    assert len(raw) <= mio_advice.STATUS_BYTES and read_status_snapshot(raw) is not None


# -- status and the console ------------------------------------------------------


def _status_view(tmp_path, monkeypatch, raw=None, *, reader="operator", as_of=T0 + 10):
    from azazel_nexus import runtime_paths, status_view

    monkeypatch.setenv("AZAZEL_ROOT", str(tmp_path))
    if raw is not None:
        path = runtime_paths.mio_advice_status_path(reader=reader)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    return status_view._mio_advice(as_of, reader)


def test_without_the_unit_the_section_says_unavailable_and_still_advice_only(tmp_path, monkeypatch):
    section = _status_view(tmp_path, monkeypatch)
    assert (section["status"], section["reason_code"]) == ("unavailable", "snapshot_absent_or_refused")
    assert (section["label"], section["authority"], section["notice"]) == (
        "advice-only", "none", EDGE_NOTICE)


def test_a_fresh_snapshot_is_shown_per_incident(tmp_path, monkeypatch):
    section = _status_view(tmp_path, monkeypatch, snapshot_bytes([advice_event()], written_at=T0))
    assert section["status"] == "running" and section["source"]["writer"] == "az-mio-advised"
    assert section["snapshot"]["advice"][0]["incident_id"] == "inc-00000000000000a1"


def test_a_stale_or_refused_snapshot_is_not_shown_as_current(tmp_path, monkeypatch):
    raw = snapshot_bytes([advice_event()], written_at=T0)
    stale = _status_view(tmp_path, monkeypatch, raw, as_of=T0 + mio_advice.STATUS_STALE_S + 1)
    assert (stale["status"], stale["reason_code"]) == ("stale", "snapshot_expired")
    refused = _status_view(tmp_path, monkeypatch, _mutate(raw, lambda v: v.update(authority="edge")))
    assert refused["status"] == "unavailable" and refused["snapshot"] is None


def test_the_ui_reads_its_own_copy(tmp_path, monkeypatch):
    raw = snapshot_bytes([advice_event()], written_at=T0)
    section = _status_view(tmp_path, monkeypatch, raw, reader="ui")
    assert section["source"]["leaf"] == "ui" and section["status"] == "running"
    assert _status_view(tmp_path, monkeypatch, None, reader="operator")["status"] == "unavailable"


def test_the_text_line_names_label_route_knowledge_and_unverified_values(tmp_path, monkeypatch):
    import io

    from azazel_nexus.status_view import _text_mio_advice

    event = advice_event(checks=["Look at port 18081."])
    section = _status_view(tmp_path, monkeypatch, snapshot_bytes([event], written_at=T0))
    out = io.StringIO()
    _text_mio_advice(section, out)
    text = out.getvalue()
    assert DISPLAY_LABEL_NONE in text and "no model: no_model_pins" in text
    assert "Knowledge: T1059" in text and "port 18081" in text
    assert "Edge decides and enforces, Nexus executes nothing" in text


def test_the_ui_model_copies_the_section():
    from azazel_nexus.ui_model import UI_SECTIONS

    assert "mio_advice" in UI_SECTIONS


def test_the_console_card_is_advice_only_and_never_says_something_happened():
    static = REPO / "runtime/src/azazel_nexus_runtime/ui_static"
    source = (static / "app.js").read_text(encoding="utf-8")
    start = source.index("function mioAdviceBlock(")
    card = source[start:source.index("\n  }\n", start)]
    assert "助言のみ・判断は Edge と運用者" in card
    for word in ("contained", "blocked", "封じ込め", "遮断しました", "ブロックしました", "隔離しました"):
        assert word not in card
    labels = json.loads((static / "labels.json").read_text(encoding="utf-8"))
    texts = json.dumps(labels.get("mio_advice", {}), ensure_ascii=False)
    assert DISPLAY_LABEL_MODEL not in texts or "未検証" in texts
    assert "contained" not in texts and "blocked" not in texts


# -- advice never reaches Edge or enforcement ---------------------------------------


def _importers(stem: str) -> set:
    found = set()
    for root in (REPO / "src/azazel_nexus", REPO / "runtime/src/azazel_nexus_runtime"):
        for path in root.rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom):
                    names = [node.module or ""] + [f"{node.module or ''}.{a.name}" for a in node.names]
                elif isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                else:
                    continue
                if any(name.split(".")[-1] == stem for name in names):
                    found.add(path.name)
    return found


def test_only_the_advice_unit_and_the_readers_import_the_advice_modules():
    users = _importers("mio_advice") | _importers("mio_advice_ledger") | _importers("mio_advice_store")
    assert users <= {"mio_advised.py", "mio_advice_store.py", "mio_advice_ledger.py", "mio_model_transport.py",
                     "status_view.py", "mio_advice.py"}, users


def test_the_snapshot_is_written_only_to_its_two_leaves(tmp_path):
    from azazel_nexus_runtime import mio_advised

    root = tmp_path / "root"
    status_dir = root / mio_advised.STATUS_DIR.lstrip("/")
    status_dir.mkdir(parents=True)
    ui = root / "var/lib/azazel/run/ui-read/mio-advice/status.json"
    ui.parent.mkdir(parents=True)
    advisor = mio_advised.Advisor(root, mio=None, recent_path=tmp_path / "absent.json",
                                  ui_path=ui, clock=lambda: T0)
    advisor.open()
    advisor.advice = [advice_event()]
    before = set(tmp_path.rglob("*"))
    advisor.write_status()
    written = {p.relative_to(root).as_posix() for p in set(tmp_path.rglob("*")) - before if p.is_file()}
    assert written == {"var/lib/azazel/run/mio-advice-status/status.json",
                       "var/lib/azazel/run/ui-read/mio-advice/status.json"}
    assert ui.read_bytes() == (status_dir / "status.json").read_bytes()
    assert read_status_snapshot(ui.read_bytes())["advice"][0]["incident_id"] == "inc-00000000000000a1"


def test_no_edge_intake_or_enforcement_module_reads_the_advice():
    forbidden = re.compile(r"mio-advice|mio_advice")
    for name in ("edge_intaked.py", "incident_explaind.py", "activation_controller.py",
                 "arbiter.py", "ops_serve.py"):
        path = REPO / "runtime/src/azazel_nexus_runtime" / name
        if path.exists():
            assert not forbidden.search(path.read_text(encoding="utf-8")), name


def test_every_fallback_reason_and_section_reason_has_a_japanese_label():
    labels = json.loads((REPO / "runtime/src/azazel_nexus_runtime/ui_static/labels.json")
                        .read_text(encoding="utf-8"))
    assert set(labels["mio_advice"]["fallback"]) == set(mio_advice.FALLBACK_REASONS)
    for code in ("fabric_unavailable", "model_pins_refused", "snapshot_absent_or_refused",
                 "snapshot_expired"):
        assert code in labels["reasons"], code


def test_the_unit_writes_status_with_the_ui_copy_path_and_its_leaf_is_installed():
    from azazel_nexus.layout import LAYOUT
    from azazel_nexus_runtime.hardening import PROFILES

    spec = next(s for s in LAYOUT if s.path == "/var/lib/azazel/run/ui-read/mio-advice")
    assert (spec.mode, spec.owner, spec.group) == (0o2750, "azmioadvice", "azui")
    unit = next(p for p in PROFILES if p.unit == "azazel-mio-advised.service")
    assert "/var/lib/azazel/run/ui-read/mio-advice" in unit.optional_read_write_paths
    install = (REPO / "packaging/install.sh").read_text(encoding="utf-8")
    assert "make_owned_dir 2750 azmioadvice azui /var/lib/azazel/run/ui-read/mio-advice" in install
    source = (REPO / "runtime/src/azazel_nexus_runtime/mio_advised.py").read_text(encoding="utf-8")
    assert 'ui_copy_path("mio_advice_status")' in source


def test_the_console_shows_the_advice_on_the_selected_incident(tmp_path):
    """The real app.js against a stub DOM, with the demo read model."""
    import os
    import shutil
    import subprocess

    from azazel_nexus.ui_model import project
    from azazel_nexus_runtime.ui_serve import browser_json

    if shutil.which("node") is None:
        pytest.skip("node is not installed")
    static = REPO / "runtime/src/azazel_nexus_runtime/ui_static"
    view = json.loads((REPO / "tests/fixtures/ui/demo-status-view.json").read_text(encoding="utf-8"))
    model = tmp_path / "model.json"
    model.write_bytes(browser_json(project(view, origin={"kind": "fixture"},
                                           served_at="2026-09-21T04:01:00Z")))
    out = subprocess.run(
        ["node", str(Path(__file__).with_name("ui_poll_harness.js")), str(static / "app.js"),
         str(static / "labels.json"), str(model)],
        capture_output=True, text=True, timeout=60, env={**os.environ, "MODE": "mio_advice"},
        check=True)
    result = json.loads(out.stdout.strip().splitlines()[-1])
    assert "harness_error" not in result, result
    assert result and all(v is True for v in result.values()), result
