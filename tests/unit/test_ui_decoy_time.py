"""The decoy card shows the last contact in the operator's local time, like
the other cards (pilot, 2026-12-13: it showed the raw UTC string)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[2] / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static" / "app.js"


def _fn(script, name):
    start = script.index(f"  function {name}(")
    return script[start:script.index("\n  }\n", start) + 4]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_last_contact_is_shown_in_local_time():
    script = APP.read_text(encoding="utf-8")
    sections = {"decoy_records": {"status": "observed", "contacts": 6, "redirected_contacts": 6,
                                  "login_attempts": 0, "last_contact_at": "2026-12-13T13:25:56Z"}}
    program = (f"var SECTIONS = {json.dumps(sections)};\n"
               "function section(k) { return SECTIONS[k] === undefined ? null : SECTIONS[k]; }\n"
               "function text(v) { return String(v); } function decoyIntakeFact() { return ''; }\n"
               + _fn(script, "recordTime") + _fn(script, "decoyFacts")
               + "\nconsole.log(JSON.stringify(decoyFacts().facts));")
    env = {"TZ": "Asia/Tokyo", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"}
    facts = json.loads(subprocess.run(["node", "-e", program], check=True, capture_output=True,
                                      text=True, env=env).stdout)
    line = [f for f in facts if f and f.startswith("最新の接触：")][0]
    assert "T13:25:56Z" not in line
    assert "22:25:56" in line
