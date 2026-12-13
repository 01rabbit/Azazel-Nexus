"""The loop's part colours come from each read unit, even when the services
section is degraded by another unit's failure (found on the pilot, 2026-12-13)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[2] / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static" / "app.js"


def _function(script: str, name: str) -> str:
    start = script.index("  function " + name + "(")
    end = script.index("\n  }\n", start) + len("\n  }\n")
    return script[start:end]


def _tones(services, names_list):
    script = APP.read_text(encoding="utf-8")
    source = "\n".join(_function(script, n) for n in ("worstTone", "unitsOf", "unitNamed", "loopUnitsTone"))
    program = (
        'var TONE_ORDER = ["bad", "warn", "unknown", "ok"];\n'
        f"var SERVICES = {json.dumps(services)};\n"
        "function section(k) { return k === 'services' ? SERVICES : null; }\n"
        + source
        + f"\nconsole.log(JSON.stringify({json.dumps(names_list)}.map(loopUnitsTone)));"
    )
    out = subprocess.run(["node", "-e", program], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def unit(name, active, status="read"):
    return {"unit": name + ".service", "status": status, "active_state": active}


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_degraded_section_keeps_each_read_units_tone():
    services = {"status": "degraded", "reason_code": "unit_failed", "snapshot": {"units": [
        unit("azazel-edge-intaked", "active"), unit("azazel-edge-gateway", "inactive"),
        unit("azazel-edge-gateway-source", "failed"), unit("azazel-mio-entryd", "active", status="unreadable")]}}
    assert _tones(services, [["azazel-edge-intaked"], ["azazel-edge-gateway"], ["azazel-edge-gateway-source"],
                             ["azazel-mio-entryd"], ["azazel-not-listed"], ["azazel-edge-intaked", "azazel-edge-gateway"]]) \
        == ["ok", "warn", "bad", "unknown", "unknown", "warn"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_an_unread_section_is_unknown_for_every_part():
    old = {"units": [unit("azazel-edge-intaked", "active")]}
    for services in (None, {"status": "unavailable"}, {"status": "degraded", "snapshot": {}},
                     {"status": "stale", "snapshot": old}, {"status": "permission_denied", "snapshot": old}):
        assert _tones(services, [["azazel-edge-intaked"]]) == ["unknown"]
