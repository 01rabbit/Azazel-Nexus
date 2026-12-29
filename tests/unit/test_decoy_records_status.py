"""The decoy's records reach status as counts only (ADR-0029 D6)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from azazel_nexus import decoy_records, status_view

NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc).timestamp()
APP = Path(__file__).resolve().parents[2] / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static" / "app.js"


def record(at, service="ssh", outcome="login_refused", **extra):
    base = {"schema": decoy_records.RECORD_SCHEMA, "at": at, "service": service, "port": 12222 if service == "ssh" else 18080,
            "outcome": outcome, "username": "root", "password_len": 9}
    return {**base, **extra}


def write(directory: Path, day: str, lines):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{day}.jsonl").write_text("".join(
        (line if isinstance(line, str) else json.dumps(line)) + "\n" for line in lines), encoding="ascii")


def test_counts_cover_the_last_24_hours_and_never_carry_a_username(tmp_path):
    d = tmp_path / "records"
    write(d, "2026-12-12", [record("2026-12-12T11:00:00Z"),  # outside the window
                            record("2026-12-12T13:00:00Z", attempts=[{"username": "admin", "password_len": 5}] * 3,
                                   redirected_from_port=22)])
    write(d, "2026-12-13", [record("2026-12-13T09:30:00Z", service="http", outcome="login_refused",
                                   redirected_from_port=80),
                            record("2026-12-13T10:00:00Z", service="http", outcome="closed", username=None,
                                   password_len=None),
                            "not json", json.dumps({"schema": "other"}),
                            record("2026-12-13T12:00:01Z")])  # after now
    s = decoy_records.summarize(NOW, d)
    assert s["status"] == "observed" and s["contacts"] == 3 and s["redirected_contacts"] == 2
    assert s["by_service"] == {"ssh": 1, "http": 2}
    assert s["by_outcome"]["login_refused"] == 2 and s["by_outcome"]["closed"] == 1
    assert s["login_attempts"] == 4 and s["rejected_lines"] == 2
    assert s["last_contact_at"] == "2026-12-13T10:00:00Z"
    text = json.dumps(s)
    assert "root" not in text and "admin" not in text and "password_len\":" not in text
    assert s["source"]["not_shown"] == ["username", "password_len", "attempts"]


def test_absent_unreadable_link_and_no_clock(tmp_path):
    assert decoy_records.summarize(NOW, tmp_path / "none")["status"] == "absent"
    assert decoy_records.summarize(None, tmp_path)["status"] == "unknown"
    d = tmp_path / "records"
    d.mkdir()
    target = tmp_path / "elsewhere.jsonl"
    target.write_text(json.dumps(record("2026-12-13T10:00:00Z")) + "\n")
    os.symlink(target, d / "2026-12-13.jsonl")
    assert decoy_records.summarize(NOW, d)["reason_code"] == "segment_not_readable"
    plain = tmp_path / "file"
    plain.write_text("")
    assert decoy_records.summarize(NOW, plain)["status"] == "not_readable"


def test_status_section_operator_reads_records_ui_reads_the_copy(tmp_path, monkeypatch):
    monkeypatch.setenv("AZAZEL_ROOT", str(tmp_path))
    write(tmp_path / "var/lib/azazel/decoy-records", "2026-12-13", [record("2026-12-13T10:00:00Z")])
    operator = status_view._decoy(NOW)
    assert operator["status"] == "observed" and operator["contacts"] == 1 and operator["authority"] == "none"
    absent = status_view._decoy(NOW, "ui")
    assert absent["status"] == "unavailable" and absent["reason_code"] == "ui_copy_absent_or_refused"
    copy = decoy_records.ui_copy_path()
    copy.parent.mkdir(parents=True)
    copy.write_bytes(decoy_records.ui_copy_body(NOW - 30, tmp_path / "var/lib/azazel/decoy-records"))
    ui = status_view._decoy(NOW, "ui")
    assert ui["status"] == "observed" and ui["contacts"] == 1 and ui["source"]["freshness"] == "fresh"
    assert {k: ui[k] for k in ("contacts", "by_service", "by_outcome", "login_attempts")} == {
        k: operator[k] for k in ("contacts", "by_service", "by_outcome", "login_attempts")}
    assert "root" not in json.dumps(ui)
    stale = status_view._decoy(NOW + decoy_records.UI_COPY_STALE_S, "ui")
    assert stale["status"] == "unknown" and stale["reason_code"] == "ui_copy_stale" and "contacts" not in stale
    future = status_view._decoy(NOW - 60, "ui")
    assert future["reason_code"] == "ui_copy_stale" and future["source"]["freshness"] == "future"


def test_the_ui_copy_carries_counts_only_and_its_reader_is_strict(tmp_path):
    d = tmp_path / "records"
    write(d, "2026-12-13", [record("2026-12-13T10:00:00Z", attempts=[{"username": "admin", "password_len": 5}])])
    body = decoy_records.ui_copy_body(NOW, d)
    assert b"admin" not in body and b"root" not in body and b"password_len" not in body
    value = decoy_records.read_ui_copy(body)
    assert value["contacts"] == 1 and value["written_at"] == int(NOW)
    absent = decoy_records.ui_copy_body(NOW, tmp_path / "none")
    assert decoy_records.read_ui_copy(absent)["status"] == "absent"

    def refused(change):
        doc = json.loads(body)
        change(doc)
        return decoy_records.read_ui_copy(json.dumps(doc).encode()) is None

    assert refused(lambda d: d.update(username="root"))
    assert refused(lambda d: d.update(schema="azazel-nexus/decoy-records-ui/v0"))
    assert refused(lambda d: d.update(contacts=-1))
    assert refused(lambda d: d.update(contacts=True))
    assert refused(lambda d: d["by_service"].update(telnet=1))
    assert refused(lambda d: d.update(status="observed", reason_code="segment_not_readable"))
    assert refused(lambda d: d.update(last_contact_at="yesterday"))
    assert refused(lambda d: d.update(written_at=1.5))
    assert decoy_records.read_ui_copy(b" " * (decoy_records.UI_COPY_BYTES + 1)) is None


def test_the_decoy_writes_the_copy_and_never_stops_for_it(tmp_path):
    decoy = pytest.importorskip("azazel_nexus_runtime.decoy")
    from azazel_nexus_runtime.status_snapshot import UiCopy

    d = tmp_path / "records"
    write(d, "2026-12-13", [record("2026-12-13T10:00:00Z")])
    leaf = tmp_path / "ui"
    leaf.mkdir()
    assert decoy.write_counts_copy(UiCopy(leaf / "status.json", name="t", warn=lambda _: None), d, NOW)
    assert decoy_records.read_ui_copy((leaf / "status.json").read_bytes())["contacts"] == 1
    missing = UiCopy(tmp_path / "no" / "status.json", name="t", warn=lambda _: None)
    assert decoy.write_counts_copy(missing, d, NOW) is False


def test_the_path_matches_the_decoy_contract():
    contract = pytest.importorskip("azazel_nexus_runtime.decoy_contract")
    assert decoy_records.RECORDS_DIRECTORY == contract.RECORDS_DIRECTORY
    decoy = pytest.importorskip("azazel_nexus_runtime.decoy")
    assert decoy_records.RECORD_SCHEMA == decoy.RECORD_SCHEMA
    assert decoy_records.SEGMENT_LIMIT == decoy.SEGMENT_LIMIT
    # Historical records remain readable; only HTTP may be activated now.
    assert tuple(decoy_records.SERVICES) == ("ssh", "http")
    assert tuple(decoy.SERVICES) == ("http",)
    assert set(decoy.SERVICES) <= set(decoy_records.SERVICES)
    assert decoy_records.UI_COPY_LEAF == contract.UI_COPY_DIRECTORY


def _function(script: str, name: str) -> str:
    start = script.index("  function " + name + "(")
    end = script.index("\n  }\n", start) + len("\n  }\n")
    return script[start:end]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_console_shows_counts_and_the_missing_ui_copy():
    script = APP.read_text(encoding="utf-8")
    source = "\n".join(_function(script, n) for n in ("text", "recordTime", "decoyIntakeFact", "decoyFacts"))

    def facts(section):
        program = (f"var SEC = {json.dumps(section)};\n"
                   "function section(k) { return k === 'decoy_records' ? SEC : null; }\n" + source
                   + "\nconsole.log(JSON.stringify(decoyFacts()));")
        return json.loads(subprocess.run(["node", "-e", program], check=True, capture_output=True, text=True).stdout)

    seen = facts({"status": "observed", "contacts": 3, "redirected_contacts": 2, "login_attempts": 4,
                  "last_contact_at": "2026-12-13T10:00:00Z"})
    assert seen["tone"] == "info" and "おとりへの接触 3（うち Edge が誘導した 2）・ログイン試行 4" in seen["facts"][0]
    assert "Nexus は何もしていない" in "".join(seen["facts"])
    assert facts({"status": "unavailable", "reason_code": "ui_copy_absent_or_refused"})["tone"] == "unknown"
    assert facts({"status": "unknown", "reason_code": "ui_copy_stale"})["tone"] == "unknown"
    assert facts({"status": "absent"})["tone"] == "info"
    assert facts(None)["tone"] == "unknown"


def test_the_text_line_appears_only_once_the_decoy_has_records(tmp_path):
    import io

    out = io.StringIO()
    status_view._text_decoy({"status": "absent"}, out)
    assert out.getvalue() == ""
    status_view._text_decoy({"status": "observed", "contacts": 3, "redirected_contacts": 2, "login_attempts": 4,
                             "last_contact_at": "2026-12-13T10:00:00Z"}, out)
    assert "3 contacts, 2 redirected, 4 login attempts, last 2026-12-13T10:00:00Z" in out.getvalue()
