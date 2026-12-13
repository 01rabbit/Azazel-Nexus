"""The loop's Knowledge Lite count comes from knowledge-lited's snapshot when
the UI's account cannot read the bundle (pilot, 2026-12-13)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[2] / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static" / "app.js"


def _knowledge_facts(sections):
    script = APP.read_text(encoding="utf-8")
    start = script.index("  function loopParts(")
    body = script[start:script.index("\n  }\n", start) + 4]
    program = (
        f"var SECTIONS = {json.dumps(sections)};\n"
        "var state = {model: {summary: {}, authority: {}}};\n"
        "function section(k) { return SECTIONS[k] === undefined ? null : SECTIONS[k]; }\n"
        "function routesOf() { return null; } function basisOf() { return null; }\n"
        "function modelProvided() { return {provided: false}; } function mioAdviceFact() { return ''; } function mioLoopTone() { return 'unknown'; } function passiveObservationFact() { return ''; } function loopUnitsTone() { return 'unknown'; }\n"
        "function worstTone(t) { return t[0]; } function toneOf() { return 'unknown'; }\n"
        "function word() { return {ja: ''}; } function text(v) { return String(v); }\n"
        + body
        + "\nconsole.log(JSON.stringify(loopParts().knowledge.facts));"
    )
    out = subprocess.run(["node", "-e", program], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_count_falls_back_to_the_knowledge_status_snapshot():
    ready = {"readiness": {"word": "functional"}}
    # The UI's copy: no bundle, but the v2 snapshot has the count.
    facts = _knowledge_facts({"knowledge_lite": {**ready, "bundle": None},
                              "knowledge_status": {"snapshot": {"static_count": 72}}})
    assert "ATT&CK 技法 72 件" in facts
    # The operator's view keeps the bundle's own count.
    facts = _knowledge_facts({"knowledge_lite": {**ready, "bundle": {"static_count": 9}},
                              "knowledge_status": {"snapshot": {"static_count": 72}}})
    assert "ATT&CK 技法 9 件" in facts
    # A v1 snapshot (no count) shows no count.
    facts = _knowledge_facts({"knowledge_lite": {**ready, "bundle": None},
                              "knowledge_status": {"snapshot": {"state": "available"}}})
    assert not any("ATT&CK" in (f or "") for f in facts)
