"""The loop's M.I.O. tone counts the advice unit and does not drop to 注意 for
a unit this boot withheld as outside the lease (found on the pilot,
2026-12-13: advice running, referenced outside the lease, part shown 注意)."""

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


def _tone(sections):
    script = APP.read_text(encoding="utf-8")
    body = "".join(_fn(script, n) for n in ("worstTone", "unitNamed", "loopUnitsTone",
                                             "withheldOutsideLease", "mioLoopTone"))
    tone_order = script[script.index("var TONE_ORDER"):]
    tone_order = tone_order[:tone_order.index(";") + 1]
    program = (f"var SECTIONS = {json.dumps(sections)};\n" + tone_order + "\n"
               "function section(k) { return SECTIONS[k] === undefined ? null : SECTIONS[k]; }\n"
               "function unitsOf() { var s = section('services'); return (s && s.snapshot && s.snapshot.units) || []; }\n"
               + body + "\nconsole.log(JSON.stringify(mioLoopTone()));")
    return json.loads(subprocess.run(["node", "-e", program], check=True, capture_output=True, text=True).stdout)


def _services(units, withheld):
    return {"status": "read", "snapshot": {
        "units": [{"unit": u, "status": "read", "active_state": a} for u, a in units],
        "activation_pass": {"status": "read", "summary": {"withheld_units": withheld}}}}


OUT = [{"unit": "azazel-mio-referenced.service", "reason": "outside_lease_scope"}]
UNITS = [("azazel-mio-entryd.service", "active"), ("azazel-mio-referenced.service", "inactive")]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_unit_withheld_outside_the_lease_does_not_lower_the_tone():
    assert _tone({"services": _services(UNITS, OUT), "mio_advice": {"status": "running"}}) == "ok"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_other_stops_still_lower_the_tone():
    held = [{"unit": "azazel-mio-referenced.service", "reason": "health_failed"}]
    assert _tone({"services": _services(UNITS, held), "mio_advice": {"status": "running"}}) == "warn"
    assert _tone({"services": _services(UNITS, OUT), "mio_advice": {"status": "degraded"}}) == "warn"
    assert _tone({"services": _services(UNITS, OUT), "mio_advice": {"status": "unavailable"}}) == "warn"
    failed = [("azazel-mio-entryd.service", "failed"), ("azazel-mio-referenced.service", "inactive")]
    assert _tone({"services": _services(failed, OUT), "mio_advice": {"status": "running"}}) == "bad"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_advice_withheld_outside_the_lease_is_not_a_fault():
    both = OUT + [{"unit": "azazel-mio-advised.service", "reason": "outside_lease_scope"}]
    assert _tone({"services": _services(UNITS, both), "mio_advice": {"status": "unavailable"}}) == "ok"
