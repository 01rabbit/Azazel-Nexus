"""The M.I.O. settings card's model host line follows the records (found on
the pilot, 2026-12-13: pins loaded and a host outside the product answering,
while the line said a model could not be used)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[2] / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static" / "app.js"


def _line(sections, pins_state, granted=True):
    script = APP.read_text(encoding="utf-8")
    absent = script[script.index("  var MIO_HOST_ABSENT"):]
    absent = absent[:absent.index(";\n") + 2]
    start = script.index("  function mioHostLine(")
    body = script[start:script.index("\n  }\n", start) + 4]
    program = (f"var SECTIONS = {json.dumps(sections)};\n" + absent
               + "function section(k) { return SECTIONS[k] === undefined ? null : SECTIONS[k]; }\n"
               "function text(v) { return String(v); }\n" + body
               + f"\nconsole.log(JSON.stringify(mioHostLine({json.dumps(pins_state)}, {json.dumps(granted)})));")
    return json.loads(subprocess.run(["node", "-e", program], check=True, capture_output=True, text=True).stdout)


def _advice(advice, pins="loaded"):
    return {"mio_advice": {"status": "running", "snapshot": {"model_pins": pins, "advice": advice}}}


ABSENT = "この版にはまだありません。HG-05"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_model_answer_names_the_model():
    line = _line(_advice([{"route_used": "local", "model": "qwen3:1.7b"}]), "loaded")
    assert line == ("この版には含まれていません。この端末では版の外で入れた Ollama が応答し、"
                    "直近の助言は qwen3:1.7b で作りました。")
    nested = _line(_advice([{"route": {"used": "local", "model": "qwen3:1.7b"}}]), None)
    assert "qwen3:1.7b で作りました" in nested


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_pins_without_a_model_answer_say_it_is_not_used_yet():
    expected = "この版には含まれていません。版の外で入れた Ollama があれば、次の助言から使います（まだ使った記録はありません）。"
    assert _line(_advice([{"route_used": "none", "fallback_reason": "no_model_pins"}]), "loaded") == expected
    assert _line(_advice([], pins="loaded"), None) == expected


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_otherwise_the_line_is_unchanged():
    assert _line(_advice([], pins="absent"), "absent").startswith(ABSENT)
    assert _line({}, None).startswith(ABSENT)
    assert _line(_advice([{"route_used": "none"}], pins="refused"), "refused").startswith(ABSENT)
    assert _line(_advice([], pins="loaded"), "loaded", granted=False).startswith(ABSENT)
