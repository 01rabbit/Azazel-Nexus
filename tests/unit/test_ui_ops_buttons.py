"""The console's buttons for the ADR-0028 operations (D6 a, D6 b, D6 c, D7).

Runs the real `app.js` in a stub DOM (`ui_ops_harness.js`): one press plus at
most one confirmation, the refusal sentence, the saved-fixture demonstration,
the passphrase dropped when the operator leaves the screen, a restart button
only beside a unit from `ops_contract.RESTARTABLE_UNITS`, and the network role
card on NOC (a plan on each change, apply with one confirmation, the countdown
with confirm and undo, the fresh-login refusal, no hardware address) with the
pending bar above every screen (on another screen, after a reload, never in a
demonstration), the re-commissioning card below it (shown only when the
roles confirmed there need it or a run is in progress; the helper's absence
said with no button; one press and one confirmation per stage; the payload
saved as a file; the pasted signature checked for shape and sent with the
digest the card showed; no press while the node waits for a reboot), the bandwidth card on NOC (a
device's role and name, the roles' ceilings, pause and resume, each one press
and one confirmation, no hardware address), and the M.I.O. settings screen
(its own tab; the state card says when the advice unit is not granted and
that the model host is not in this build; the external route shown and never
selectable; the pinned models' order; 今の設定に戻す; 反映 with one
confirmation that says what changes and how to undo it; the session alone
is enough, with no login step; a demonstration shows the sentence only). The static checks pin the
labels to the contract the server uses.

Owner, 2026-12-12: the 5-second redraw patches the screen, so a button whose
data did not change, an open confirmation and a value typed in the focused
field are the same nodes after a tick, and a read-only part still changes;
after a reboot stage with the automatic reboot (or while the run waits for
a boot) a lost connection is said as the reboot, never as "press again";
the access point card is one state line with the SSID and the device count,
a table (channel, encryption, power, the radio by its kind), the empty-case
line, one password button and one note, with no interface name or address.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from azazel_nexus_runtime import ops_contract, ops_netroles

STATIC = Path(__file__).resolve().parents[2] / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static"


def _labels() -> dict:
    return json.loads((STATIC / "labels.json").read_text(encoding="utf-8"))


def test_labels_carry_the_contract_s_sentences_and_restart_list():
    ops = _labels()["ops"]
    assert ops["results"] == ops_contract.RESULT_SENTENCES_JA
    assert ops["restartable"] == list(ops_contract.RESTARTABLE_UNITS)
    assert set(ops["verbs"]) == set(ops_contract.VERBS)
    assert all(re.search(r"[぀-ヿ]", v) for v in ops["verbs"].values())


def test_labels_carry_the_network_role_words_and_plan_notes():
    ops = _labels()["ops"]
    assert ops["net_notes"] == ops_contract.NET_NOTES_JA
    assert ops["net_roles"] == ops_netroles.ROLE_LABELS_JA


def test_labels_carry_the_bandwidth_role_words_and_reasons():
    ops = _labels()["ops"]
    assert ops["bw_roles"] == ops_contract.BW_ROLE_LABELS_JA
    assert ops["bw_notes"] == ops_contract.BW_NOTES_JA
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    roles = re.search(r"var BW_ROLES = (\[[^\]]*\]);", script).group(1)
    assert json.loads(roles) == [role for role, _, _ in ops_contract.BW_DEFAULT_ROLES]


def test_labels_carry_the_recommissioning_stage_words():
    assert _labels()["ops"]["recommission_stages"] == ops_contract.RECOMMISSION_STAGES_JA


def test_the_page_asks_only_the_console_s_operation_routes():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    posts = set(re.findall(r'request\("POST", "(/api/ops/[^"]+)"', script))
    assert posts == set(ops_contract.UI_ROUTES)
    assert set(re.findall(r'request\("GET", "(/api/ops/[^"]+)"', script)) == set(ops_contract.UI_GET_ROUTES)
    # Every operation POST carries the session's CSRF token, as logout does.
    for route in posts:
        assert f'request("POST", "{route}", ' in script
        call = script[script.index(f'request("POST", "{route}"'):]
        assert call.split("\n")[0].count("state.csrf") == 1, route


def _model(tmp_path: Path) -> Path:
    from azazel_nexus.ui_model import project
    from azazel_nexus_runtime.ui_serve import browser_json

    model = tmp_path / "model.json"
    model.write_bytes(browser_json(project(None, origin={"kind": "fixture", "notice": "n"},
                                           served_at="2026-12-12T00:00:00Z",
                                           read_reason="status_read_failed")))
    return model


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize("mode,expected", [("live", 26), ("demo", 8), ("net", 38), ("recommission", 30),
                                           ("bw", 25), ("mio", 25)])
def test_operation_buttons_against_a_stub_dom(tmp_path, mode, expected):
    out = subprocess.run(
        ["node", str(Path(__file__).with_name("ui_ops_harness.js")), str(STATIC / "app.js"),
         str(STATIC / "labels.json"), str(_model(tmp_path))],
        capture_output=True, text=True, timeout=60, env={**os.environ, "MODE": mode}, check=True)
    result = json.loads(out.stdout.strip().splitlines()[-1])
    assert "harness_error" not in result, result
    failed = [k for k, v in result.items() if v is not True]
    assert not failed and len(result) == expected, result
