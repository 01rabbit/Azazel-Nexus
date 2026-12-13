"""Memory is coloured by its pressure, not its free share (owner, 2026-12-13;
ADR-0020 amendment). The bar still shows the free share."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[2] / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static" / "app.js"
GIB = 1 << 30


def _function(script: str, name: str) -> str:
    start = script.index("  function " + name + "(")
    end = script.index("\n  }\n", start) + len("\n  }\n")
    return script[start:end]


def _levels(resources):
    script = APP.read_text(encoding="utf-8")
    start = script.index("  var LEVEL_RED")
    consts = script[start:script.index(";", start) + 1]
    group = script[script.index("  function resourceGroup("):]
    group = group[:group.index("\n") + 1]
    source = group + "\n".join(_function(script, n) for n in ("levelTone", "resourceLevels"))
    program = (
        consts + "\n"
        f"var RES = {json.dumps(resources)};\n"
        "function section(k) { return k === 'resources' ? RES : null; }\n"
        + source
        + "\nconsole.log(JSON.stringify(resourceLevels().filter(function (l) { return l.key === 'memory' || l.key === 'psi-memory'; })"
        ".map(function (l) { return [l.key, l.text, l.tone]; })));"
    )
    out = subprocess.run(["node", "-e", program], check=True, capture_output=True, text=True).stdout
    return {k: (t, tone) for k, t, tone in json.loads(out)}


def resources(available_gib, stalled_pct):
    memory = {"status": "measured", "total_bytes": 8 * GIB, "available_bytes": int(available_gib * GIB)}
    pressure = {"memory": {"status": "measured", "some": {"avg60": stalled_pct}}} if stalled_pct is not None else {}
    return {"status": "measured", "memory": memory, "pressure": pressure}


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_memory_takes_the_pressure_colour():
    # Half free and no waiting: the share shows 50% and the colour is green, not yellow.
    assert _levels(resources(4, 0.0))["memory"] == ("50%", "ok")
    # Plenty free but processes wait for memory: the colour follows the pressure.
    assert _levels(resources(6, 50.0))["memory"] == ("75%", "warn")
    assert _levels(resources(6, 80.0))["memory"] == ("75%", "bad")
    # The pressure unread: the bar is grey, whatever the share.
    assert _levels(resources(1, None))["memory"] == ("13%", "unknown")
