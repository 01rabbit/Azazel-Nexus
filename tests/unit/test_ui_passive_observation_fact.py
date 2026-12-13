"""The loop's observation part says the passive route is not used on a
gateway-only node, instead of 利用不可 (found on the pilot, 2026-12-13, where
edge-core was withheld outside the lease and the line read 「観測：利用不可」)."""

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


def _fact(obs, withheld):
    script = APP.read_text(encoding="utf-8")
    body = _fn(script, "withheldOutsideLease") + _fn(script, "passiveObservationFact")
    sections = {"services": {"snapshot": {"activation_pass": {"status": "read",
                                                              "summary": {"withheld_units": withheld}}}}}
    program = (f"var SECTIONS = {json.dumps(sections)};\n"
               "function section(k) { return SECTIONS[k] === undefined ? null : SECTIONS[k]; }\n"
               "function word(v) { return {ja: v === 'ready' ? '準備完了' : v === 'unavailable' ? '利用不可' : '不明'}; }\n"
               + body + f"\nconsole.log(JSON.stringify(passiveObservationFact({json.dumps(obs)})));")
    return json.loads(subprocess.run(["node", "-e", program], check=True, capture_output=True, text=True).stdout)


EDGE_OUT = [{"unit": "azazel-edge-core.service", "reason": "outside_lease_scope"}]
UNAVAILABLE = {"status": "unavailable", "reason_code": "observation_watch_unavailable"}


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_gateway_only_node_says_the_passive_route_is_not_used():
    assert _fact(UNAVAILABLE, EDGE_OUT) == "受動観測：使っていない（ゲートウェイのみの構成）"


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_other_states_read_as_before():
    assert _fact(UNAVAILABLE, []) == "観測：利用不可"
    assert _fact(UNAVAILABLE, [{"unit": "azazel-edge-core.service", "reason": "health_failed"}]) == "観測：利用不可"
    assert _fact({"status": "ready"}, EDGE_OUT) == "観測：準備完了"
