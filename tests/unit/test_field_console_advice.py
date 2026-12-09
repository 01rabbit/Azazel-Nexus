"""Field console (prototype): the M.I.O. advice record v2 (ADR-0022) as the console reads and shows it."""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CONSOLE = REPO / "tools" / "field_console"
if str(CONSOLE) not in sys.path:
    sys.path.insert(0, str(CONSOLE))


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, CONSOLE / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


console_state = _load("field_console_state_advice", "console_state.py")

V2 = {
    "schema": "azazel-field-console/mio-advice/v2",
    "label": "AI 助言（M.I.O. 経由・端末内モデル・未検証）", "input": "recent", "authority": "none",
    "incident_id": "inc-0123456789abcdef", "edge_would": "notify", "created_at": "2026-12-10T01:02:03Z",
    "route": {"requested": "local", "used": "local", "config": "default", "refusal": None},
    "model": "qwen3.5:2b", "model_tried": "qwen3.5:2b",
    "mio_outcome": {"state": "complete", "generation_method": "model", "model_not_available": False,
                    "fallback_reason": None, "model_attempt": None, "knowledge": "available",
                    "playbook": None, "trace_id": "mio-0123456789abcdef-1"},
    "state": "advice",
    "hypotheses": [{"statement": "The probe may reflect scanning.", "alternative": "hostile_activity",
                    "status": "proposed", "verification": "model_proposed_unverified",
                    "missing_evidence": ["probe schedule"]}],
    "evidence_gaps": ["probe schedule"], "recommendations": ["Are ports/targets sequential or targeted?"],
    "grounded_techniques": ["T1046"], "knowledge_state": "available",
    "advice_text": "仮説（M.I.O.・未検証）:\n- [hostile_activity] The probe may reflect scanning.",
    "unverified_values": [{"kind": "port", "value": "18081", "reason": "not_in_incident_input"}],
    "duration_ms": 41000,
}


def test_a_v2_record_is_read_with_its_route_and_mio_outcome(tmp_path):
    (tmp_path / "20261210T010203Z-inc-0123456789abcdef.json").write_text(json.dumps(V2))
    advice = console_state.latest_advice(str(tmp_path))
    assert advice["version"] == 2 and advice["route_used"] == "local" and advice["route_requested"] == "local"
    assert advice["model"] == "qwen3.5:2b" and advice["mio_state"] == "complete"
    assert advice["generation_method"] == "model" and advice["model_not_available"] is False
    assert advice["hypotheses"] == [{"statement": "The probe may reflect scanning.",
                                     "alternative": "hostile_activity",
                                     "verification": "model_proposed_unverified"}]
    assert advice["evidence_gaps"] == ["probe schedule"] and advice["grounded_techniques"] == ["T1046"]
    assert advice["unverified"] == [{"kind": "port", "value": "18081"}] and advice["demo"] is False


def test_a_deterministic_v2_record_keeps_why_no_model_was_used(tmp_path):
    record = dict(V2, label="決定論の案内（M.I.O.・モデルなし）", model=None, state="deterministic",
                  route={"requested": "external", "used": "none", "config": "file",
                         "refusal": "external_route_not_authorized"},
                  mio_outcome=dict(V2["mio_outcome"], generation_method="static_reference",
                                   model_not_available=True,
                                   fallback_reason="external_route_not_authorized"))
    (tmp_path / "a.json").write_text(json.dumps(record))
    advice = console_state.latest_advice(str(tmp_path))
    assert advice["route_used"] == "none" and advice["route_requested"] == "external"
    assert advice["fallback_reason"] == "external_route_not_authorized" and advice["model_not_available"]


def test_unexpected_values_in_a_record_are_dropped(tmp_path):
    record = dict(V2, route={"requested": "cloud", "used": "everything"},
                  hypotheses=[{"statement": 5}, "x"], evidence_gaps=[1, "", "gap"],
                  unverified_values=[{"kind": "shell", "value": "rm"}])
    (tmp_path / "a.json").write_text(json.dumps(record))
    advice = console_state.latest_advice(str(tmp_path))
    assert advice["route_requested"] is None and advice["route_used"] == "none"
    assert advice["hypotheses"] == [] and advice["evidence_gaps"] == ["gap"] and advice["unverified"] == []


def test_a_v1_record_is_still_read_and_marked_old(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps({
        "schema": "azazel-field-console/mio-advice/v1", "state": "advice", "model": "qwen3.5:2b",
        "created_at": "2026-12-09T00:00:00Z", "incident_id": "inc-0123456789abcdef",
        "advice_text": "状況: …", "input": "recent"}))
    advice = console_state.latest_advice(str(tmp_path))
    assert advice["version"] == 1 and advice["text"] == "状況: …"


def test_the_advice_endpoint_serves_the_newest_record_only():
    import http.client
    server_mod = _load("field_console_server_advice", "server.py")
    server_mod.console_state.latest_advice = lambda: {"version": 2, "route_used": "none"}
    httpd = server_mod.ThreadingHTTPServer(("127.0.0.1", 0), server_mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
        conn.request("GET", "/api/advice", headers={"Host": "127.0.0.1:8450"})
        response = conn.getresponse()
        assert response.status == 200
        assert json.loads(response.read()) == {"advice": {"version": 2, "route_used": "none"}}
        conn.close()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_the_soc_panel_names_the_products_guidance_deterministic():
    cop = (CONSOLE / "static" / "cop.js").read_text()
    assert "本体：決定論の案内（AI ではない）" in cop and '"AI モデルなし"' not in cop
    assert "上：本体（Nexus）の案内" in cop and "下：M.I.O. の助言（最新の記録・未検証）" in cop


NODE = shutil.which("node")

#: The smallest DOM cop.js's helpers need: elements with class, text and children.
SHIM = """
global.Node = function Node() {};
function El(tag) { this.tag = tag; this.className = ''; this.textContent = ''; this.children = []; }
El.prototype = Object.create(Node.prototype);
El.prototype.appendChild = function (c) { this.children.push(c); return c; };
global.document = { createElement: function (t) { return new El(t); } };
function flat(n) { return [n.className + '|' + n.textContent].concat(...n.children.map(flat)); }
"""


def _panel(advice) -> list:
    script = (SHIM + "const cop = require(process.argv[1]);"
              "process.stdout.write(JSON.stringify(flat(cop.mioAdvicePart(JSON.parse(process.argv[2])))));")
    done = subprocess.run([NODE, "-e", script, str(CONSOLE / "static" / "cop.js"), json.dumps(advice)],
                          capture_output=True, text=True, timeout=30, check=True)
    return json.loads(done.stdout)


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_soc_panel_shows_the_route_badge_model_and_mio_output(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(V2))
    shown = "\n".join(_panel(console_state.latest_advice(str(tmp_path))))
    assert "chip|端末内モデル" in shown and "qwen3.5:2b" in shown
    assert "[hostile_activity] The probe may reflect scanning." in shown
    assert "probe schedule" in shown and "T1046" in shown and "ポート 18081" in shown
    assert "デモ入力" not in shown


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_soc_panel_shows_no_model_and_the_disabled_external_route(tmp_path):
    record = dict(V2, input="demo", model=None,
                  route={"requested": "external", "used": "none", "refusal": "external_route_not_authorized"},
                  mio_outcome=dict(V2["mio_outcome"], generation_method="static_reference",
                                   fallback_reason="external_route_not_authorized"))
    (tmp_path / "a.json").write_text(json.dumps(record))
    shown = "\n".join(_panel(console_state.latest_advice(str(tmp_path))))
    assert "chip dim|モデルなし" in shown and "chip dim|設定：外部（無効）" in shown
    assert "external_route_not_authorized" in shown and "chip warn|デモ入力" in shown


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_soc_panel_without_a_record_says_so():
    assert any("まだありません" in line for line in _panel(None))
