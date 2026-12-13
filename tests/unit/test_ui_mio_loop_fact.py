"""The loop's M.I.O. part says whether the advice unit runs, and why not
(found on the pilot, 2026-12-13, where it said 「モデルなし」 although the
advice unit was only outside the lease)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[2] / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static" / "app.js"


def _fact(sections):
    script = APP.read_text(encoding="utf-8")
    start = script.index("  function mioAdviceFact(")
    body = script[start:script.index("\n  }\n", start) + 4]
    program = (f"var SECTIONS = {json.dumps(sections)};\n"
               "function section(k) { return SECTIONS[k] === undefined ? null : SECTIONS[k]; }\n"
               "function text(v) { return String(v); }\n" + body
               + "\nconsole.log(JSON.stringify(mioAdviceFact()));")
    return json.loads(subprocess.run(["node", "-e", program], check=True, capture_output=True, text=True).stdout)


def _pass(withheld):
    return {"services": {"snapshot": {"activation_pass": {"status": "read", "summary": {"withheld_units": withheld}}}}}


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_mio_part_says_why_advice_is_off():
    absent = {"mio_advice": {"status": "unavailable"}}
    assert _fact({**absent, **_pass([{"unit": "azazel-mio-advised.service", "reason": "outside_lease_scope"}])}) \
        == "助言の機能：停止中（承認の範囲外）"
    assert _fact({**absent, **_pass([{"unit": "azazel-mio-advised.service", "reason": "health_failed"}])}) \
        == "助言の機能：停止中（保留）"
    assert _fact({**absent, **_pass([{"unit": "azazel-auditd.service", "reason": "outside_lease_scope"}])}) \
        == "助言の機能：停止中"
    assert _fact(absent) == "助言の機能：不明"
    assert _fact({"mio_advice": {"status": "running"}}) == "助言の機能：動いています"
    assert _fact({"mio_advice": {"status": "degraded", "reason_code": "fabric_unavailable"}}) \
        == "助言の機能：制限つき（fabric_unavailable）"
