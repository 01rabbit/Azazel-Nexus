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


def test_status_section_operator_reads_ui_copy_is_not_provided(tmp_path, monkeypatch):
    monkeypatch.setenv("AZAZEL_ROOT", str(tmp_path))
    write(tmp_path / "var/lib/azazel/decoy-records", "2026-12-13", [record("2026-12-13T10:00:00Z")])
    operator = status_view._decoy(NOW)
    assert operator["status"] == "observed" and operator["contacts"] == 1 and operator["authority"] == "none"
    ui = status_view._decoy(NOW, "ui")
    assert ui["status"] == "unavailable" and ui["reason_code"] == "ui_copy_not_provided" and "contacts" not in ui


def test_the_path_matches_the_decoy_contract():
    contract = pytest.importorskip("azazel_nexus_runtime.decoy_contract")
    assert decoy_records.RECORDS_DIRECTORY == contract.RECORDS_DIRECTORY
    decoy = pytest.importorskip("azazel_nexus_runtime.decoy")
    assert decoy_records.RECORD_SCHEMA == decoy.RECORD_SCHEMA
    assert decoy_records.SEGMENT_LIMIT == decoy.SEGMENT_LIMIT
    assert tuple(decoy_records.SERVICES) == tuple(decoy.SERVICES)


def _function(script: str, name: str) -> str:
    start = script.index("  function " + name + "(")
    end = script.index("\n  }\n", start) + len("\n  }\n")
    return script[start:end]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_console_shows_counts_and_the_missing_ui_copy():
    script = APP.read_text(encoding="utf-8")
    source = "\n".join(_function(script, n) for n in ("text", "decoyFacts"))

    def facts(section):
        program = (f"var SEC = {json.dumps(section)};\n"
                   "function section(k) { return k === 'decoy_records' ? SEC : null; }\n" + source
                   + "\nconsole.log(JSON.stringify(decoyFacts()));")
        return json.loads(subprocess.run(["node", "-e", program], check=True, capture_output=True, text=True).stdout)

    seen = facts({"status": "observed", "contacts": 3, "redirected_contacts": 2, "login_attempts": 4,
                  "last_contact_at": "2026-12-13T10:00:00Z"})
    assert seen["tone"] == "info" and "接触 3（誘導経由 2）・ログイン試行 4" in seen["facts"][0]
    assert facts({"status": "unavailable", "reason_code": "ui_copy_not_provided"})["tone"] == "unknown"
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
