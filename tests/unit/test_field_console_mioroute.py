"""Field console (prototype): the M.I.O. route screen's file reader and writer."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CONSOLE = REPO / "tools" / "field_console"


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, CONSOLE / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


mioroute = _load("field_console_mioroute", "mioroute.py")


def _write(tmp_path, **kw):
    return mioroute.write(kw, path=tmp_path / "etc" / "mio-route.json",
                          history=tmp_path / "var" / "history.jsonl", now=lambda: 0, chown=False)


def test_absent_file_is_local_with_default_models(tmp_path):
    cur = mioroute.read_current(tmp_path / "none.json", owner_ok=lambda _i: True)
    assert cur == {"route": "local", "models": list(mioroute.DEFAULT_MODELS), "source": "default"}


@pytest.mark.parametrize("content", [
    "not json",
    json.dumps({"schema": "other", "route": "local"}),
    json.dumps({"schema": mioroute.ROUTE_SCHEMA, "route": "remote"}),
    json.dumps({"schema": mioroute.ROUTE_SCHEMA, "route": "local", "extra": 1}),
    json.dumps({"schema": mioroute.ROUTE_SCHEMA, "route": "local", "models": ["llama3"]}),
    json.dumps({"schema": mioroute.ROUTE_SCHEMA, "route": "local", "models": []}),
])
def test_a_file_the_advice_prototype_would_refuse_reads_as_refused(tmp_path, content):
    path = tmp_path / "mio-route.json"
    path.write_text(content, encoding="utf-8")
    assert mioroute.read_current(path, owner_ok=lambda _i: True)["source"] == "refused"


def test_a_file_not_owned_by_root_is_refused(tmp_path):
    path = tmp_path / "mio-route.json"
    path.write_text(json.dumps({"schema": mioroute.ROUTE_SCHEMA, "route": "none"}), encoding="utf-8")
    if os.geteuid() == 0:
        pytest.skip("running as root")
    assert mioroute.read_current(path)["source"] == "refused"


def test_write_local_with_order_and_history(tmp_path):
    result = _write(tmp_path, route="local", models=["qwen3:1.7b", "qwen3.5:2b"])
    assert result["current"] == {"route": "local", "models": ["qwen3:1.7b", "qwen3.5:2b"], "source": "file"}
    written = json.loads((tmp_path / "etc" / "mio-route.json").read_text(encoding="utf-8"))
    assert written == {"schema": mioroute.ROUTE_SCHEMA, "route": "local", "models": ["qwen3:1.7b", "qwen3.5:2b"]}
    assert oct((tmp_path / "etc" / "mio-route.json").stat().st_mode & 0o777) == "0o644"
    rows = (tmp_path / "var" / "history.jsonl").read_text(encoding="utf-8").splitlines()
    assert json.loads(rows[0])["before"]["source"] == "default"
    assert json.loads(rows[0])["after"] == {"route": "local", "models": ["qwen3:1.7b", "qwen3.5:2b"]}


def test_write_none_has_no_models(tmp_path):
    _write(tmp_path, route="local")
    result = _write(tmp_path, route="none")
    assert result["current"]["route"] == "none"
    assert result["history"]["before"]["route"] == "local"
    written = json.loads((tmp_path / "etc" / "mio-route.json").read_text(encoding="utf-8"))
    assert written == {"schema": mioroute.ROUTE_SCHEMA, "route": "none"}


@pytest.mark.parametrize("body", [
    {"route": "external"},
    {"route": "remote"},
    {"route": "local", "models": ["llama3"]},
    {"route": "local", "models": ["qwen3:1.7b", "qwen3:1.7b"]},
    {"route": "local", "models": []},
    {"route": "local", "endpoint": "http://example.invalid"},
])
def test_refused_requests_write_nothing(tmp_path, body):
    with pytest.raises(mioroute.RouteError):
        mioroute.write(body, path=tmp_path / "mio-route.json", history=tmp_path / "h.jsonl", chown=False)
    assert not (tmp_path / "mio-route.json").exists()
    assert not (tmp_path / "h.jsonl").exists()


def test_overview_marks_installed_models(tmp_path):
    view = mioroute.overview(path=tmp_path / "none.json", installed=lambda: ["qwen3.5:2b"],
                             owner_ok=lambda _i: True)
    assert view["selectable"] == ["local", "none"]
    assert {m["name"]: m["installed"] for m in view["allowed_models"]} == {"qwen3.5:2b": True, "qwen3:1.7b": False}
    silent = mioroute.overview(path=tmp_path / "none.json", installed=lambda: None, owner_ok=lambda _i: True)
    assert silent["ollama_answers"] is False
    assert all(m["installed"] is None for m in silent["allowed_models"])


class _Out:
    def __init__(self, stdout="", returncode=0):
        self.stdout, self.returncode = stdout, returncode


def test_trial_runs_the_fixed_demo_once_and_refuses_while_running():
    calls = []

    def idle(argv):
        calls.append(tuple(argv))
        return _Out("inactive\n" if "is-active" in argv else "")

    result = mioroute.trial_start(run=idle)
    assert result["trial"] == "running"
    assert calls[-1] == mioroute.TRIAL_ARGV
    assert "--uid=azknowledge" in mioroute.TRIAL_ARGV
    assert "/opt/azazel-nexus/demo/demo-upstream-incident.json" in mioroute.TRIAL_ARGV

    def busy(argv):
        return _Out("active\n")

    with pytest.raises(mioroute.RouteError):
        mioroute.trial_start(run=busy)
    assert mioroute.trial_state(run=busy) == "running"
