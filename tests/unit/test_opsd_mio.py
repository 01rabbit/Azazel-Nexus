"""M.I.O. settings from the operator console (ADR-0028 D6 c, ADR-0030 D4).

The operator's settings only narrow the root-owned model pins: a route
(`local` or `none`) and the pinned models to try, in order, never a digest and
never an external route. `az-opsd` writes them (the session only, recorded before
and after); the advice unit reads them and refuses a file that is not
`azops`-owned and private, a link, malformed, or naming a model the pins do
not.

In-process evidence only. What none of this shows: the setgid directory's
group on a real host, the advice unit reading the file under its sandbox, or
any model answering. Nothing here ran on hardware.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from azazel_nexus.audit import AuditLedger
from azazel_nexus_runtime import mio_advised, mio_model_settings, ops_contract, ops_mio, opsd
from azazel_nexus_runtime.mio_model_settings import (
    PINS_SCHEMA,
    SETTINGS_SCHEMA,
    ModelPins,
    SettingsRefused,
    narrow,
    read_settings,
    settings_owner_ok,
    validate_settings,
)

REPO = Path(__file__).resolve().parents[2]
A, B = "a" * 64, "b" * 64
PINS = ModelPins((("qwen3.5:2b", A), ("qwen3:1.7b", B)))
CONTEXT = {"session": "0123456789abcdef", "login_age_s": 30}


def _anyone(_info):
    return True


def _write_settings(path: Path, value, mode=0o640) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value))
    path.chmod(mode)
    return path


def _settings(route, models) -> dict:
    return {"schema": SETTINGS_SCHEMA, "route": route, "models": models}


# -- the settings file: narrowing only -------------------------------------------------


def test_no_settings_leave_the_pins_as_they_are():
    assert narrow(PINS, None) is PINS


def test_settings_choose_fewer_pinned_models_in_their_own_order_with_the_pins_digests():
    assert narrow(PINS, {"route": "local", "models": ["qwen3:1.7b"]}).models == (("qwen3:1.7b", B),)
    assert narrow(PINS, {"route": "local", "models": ["qwen3:1.7b", "qwen3.5:2b"]}).models == (
        ("qwen3:1.7b", B), ("qwen3.5:2b", A))


def test_settings_can_turn_the_model_off():
    assert narrow(PINS, {"route": "none", "models": []}) is None


def test_settings_cannot_add_a_model_the_pins_do_not_name():
    one = ModelPins((("qwen3.5:2b", A),))
    with pytest.raises(SettingsRefused):
        narrow(one, {"route": "local", "models": ["qwen3:1.7b"]})
    with pytest.raises(SettingsRefused):
        narrow(one, {"route": "local", "models": ["qwen3.5:2b", "qwen3:1.7b"]})


@pytest.mark.parametrize("value", [
    {"route": "external", "models": []},
    {"route": "remote", "models": []},
    {"route": "local", "models": []},
    {"route": "local", "models": ["qwen3.5:0.8b"]},
    {"route": "local", "models": ["llama3:8b"]},
    {"route": "local", "models": ["qwen3.5:2b", "qwen3.5:2b"]},
    {"route": "local", "models": [{"name": "qwen3.5:2b", "digest": A}]},
    {"route": "local", "models": ["qwen3.5:2b"], "digest": A},
    {"route": "local", "models": "qwen3.5:2b"},
    {"route": "none", "models": ["qwen3.5:2b"]},
    {"route": "local"},
    [],
])
def test_settings_outside_the_shape_are_refused(value):
    with pytest.raises(SettingsRefused):
        validate_settings(value)


def test_the_written_file_holds_no_digest():
    body = mio_model_settings.settings_bytes({"route": "local", "models": ["qwen3.5:2b"]})
    assert json.loads(body) == _settings("local", ["qwen3.5:2b"])
    assert A not in body.decode() and "digest" not in body.decode()


def test_no_settings_file_is_none(tmp_path):
    assert read_settings(tmp_path / "absent.json", owner_ok=_anyone) is None


def test_a_settings_file_is_read_back(tmp_path):
    path = _write_settings(tmp_path / "s.json", _settings("local", ["qwen3:1.7b"]))
    assert read_settings(path, owner_ok=_anyone) == {"route": "local", "models": ["qwen3:1.7b"]}


@pytest.mark.parametrize("value", [
    "{", "[]", json.dumps({"route": "none", "models": []}),
    json.dumps({"schema": "azazel-nexus/mio-advice-settings/v0", "route": "none", "models": []}),
    json.dumps(_settings("external", [])),
    json.dumps(_settings("local", ["qwen3.5:0.8b"])),
    json.dumps({**_settings("local", ["qwen3.5:2b"]), "digest": A}),
    json.dumps(_settings("none", [])) + " " * 2048,
])
def test_a_malformed_settings_file_is_refused(tmp_path, value):
    path = _write_settings(tmp_path / "s.json", value)
    with pytest.raises(SettingsRefused):
        read_settings(path, owner_ok=_anyone)


def test_a_linked_settings_file_is_refused(tmp_path):
    target = _write_settings(tmp_path / "s.json", _settings("none", []))
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(SettingsRefused):
        read_settings(link, owner_ok=_anyone)


def _info(uid, mode):
    return SimpleNamespace(st_uid=uid, st_mode=0o100000 | mode)


@pytest.mark.parametrize("uid,mode,accepted", [
    (990, 0o640, True), (990, 0o600, True), (990, 0o440, True),
    (990, 0o660, False), (990, 0o644, False), (990, 0o604, False), (990, 0o740, False),
    (991, 0o640, False), (0, 0o640, False),
])
def test_only_an_azops_owned_private_file_is_accepted(uid, mode, accepted):
    assert settings_owner_ok(_info(uid, mode), owner_uid=lambda: 990) is accepted


def test_without_the_azops_account_no_settings_file_is_accepted():
    assert settings_owner_ok(_info(990, 0o640), owner_uid=lambda: None) is False
    assert settings_owner_ok(_info(0, 0o640), owner_uid=lambda: 0) is False


def test_the_default_owner_check_refuses_this_test_account_s_file(tmp_path):
    # The test account is not azops: the production check refuses its file.
    path = _write_settings(tmp_path / "s.json", _settings("none", []))
    with pytest.raises(SettingsRefused):
        read_settings(path)


# -- the advice unit reads the narrowing ---------------------------------------------------


class _Host:
    """Stands in for the model host's inventory; records each path asked."""

    def __init__(self, installed):
        self.installed, self.paths = installed, []

    def __call__(self, host, port, timeout):
        assert (host, port) == ("127.0.0.1", 11434)
        return self

    def request(self, method, path, body=None, headers=None):
        self.paths.append(path)

    def getresponse(self):
        models = [{"name": n, "size": 1, "digest": d} for n, d in self.installed]
        return SimpleNamespace(status=200, read=lambda _n: json.dumps({"models": models}).encode())

    def close(self):
        pass


def _advisor(tmp_path, settings, host):
    root = tmp_path / "root"
    (root / mio_advised.STATE_DIR.lstrip("/")).mkdir(parents=True)
    mio = SimpleNamespace(MioModelUnavailable=RuntimeError, schema_for=lambda task, prompt: {})
    return mio_advised.Advisor(
        root, mio=mio, pins_reader=lambda _p: PINS, settings_reader=settings,
        connection_factory=host, recent_path=tmp_path / "recent.json")


def test_the_advice_unit_reads_the_settings_from_the_fixed_path(tmp_path):
    seen = []
    advisor = _advisor(tmp_path, lambda p: seen.append(p) or None, _Host(PINS.models))
    advisor._route()
    assert seen == [advisor.root / "var/lib/azazel/state/mio-settings/settings.json"]


def test_the_operator_s_order_decides_which_pinned_model_is_tried_first(tmp_path):
    host = _Host(PINS.models)
    advisor = _advisor(tmp_path, lambda _p: {"route": "local", "models": ["qwen3:1.7b", "qwen3.5:2b"]}, host)
    requested, transport, reason = advisor._route()
    assert (requested, reason) == ("local", None)
    assert (transport.last_model, transport.model_digest) == ("qwen3:1.7b", B)


def test_no_model_chosen_by_the_operator_asks_the_host_nothing(tmp_path):
    host = _Host(PINS.models)
    advisor = _advisor(tmp_path, lambda _p: {"route": "none", "models": []}, host)
    assert advisor._route() == ("none", None, "model_off_by_operator")
    assert host.paths == [] and advisor.pins_state == "loaded"


def _refuse(_path):
    raise SettingsRefused()


@pytest.mark.parametrize("reader", [
    _refuse, lambda _p: {"route": "local", "models": ["qwen3:1.7b"]},
])
def test_refused_settings_or_one_outside_the_pins_mean_no_model(tmp_path, reader):
    host = _Host(PINS.models)
    one = ModelPins((("qwen3.5:2b", A),))
    advisor = _advisor(tmp_path, reader, host)
    advisor.pins_reader = lambda _p: one
    assert advisor._route() == ("none", None, "model_settings_refused")
    assert host.paths == []


def test_without_pins_the_settings_are_not_even_read(tmp_path):
    advisor = _advisor(tmp_path, lambda _p: pytest.fail("settings read without pins"), _Host(()))
    advisor.pins_reader = lambda _p: None
    assert advisor._route() == ("none", None, "no_model_pins")


def test_the_new_fallback_reasons_are_closed_words():
    from azazel_nexus.mio_advice import FALLBACK_REASONS

    assert {"model_off_by_operator", "model_settings_refused"} <= set(FALLBACK_REASONS)


# -- the operations service's two verbs -----------------------------------------------------


def _mio(tmp_path, *, pins=PINS, granted=False, directory=True):
    settings_path = tmp_path / "mio-settings" / "settings.json"
    if directory:
        settings_path.parent.mkdir()

    def pins_reader(_path):
        if pins == "refused":
            raise mio_model_settings.PinsRefused()
        return pins

    return ops_mio.MioSettings(
        settings_path=settings_path, pins_reader=pins_reader,
        settings_reader=lambda p: read_settings(p, owner_ok=_anyone),
        advice_granted=lambda: granted)


def _service(tmp_path, settings):
    ledger = AuditLedger(tmp_path / "ops.jsonl", private=True)
    ids = iter(f"{n:016x}" for n in range(1, 100))
    service = opsd.OpsService(ledger=ledger, verbs={v.name: v for v in opsd.mio_verbs(settings)},
                              clock=lambda: 1_800_000_000.0, request_id=lambda: next(ids))
    return service, ledger


def _events(ledger):
    return [entry.event for entry in ledger]


def _set(service, route, models, context=CONTEXT):
    return service.handle({"verb": "mio.settings.set", "arguments": {"route": route, "models": models},
                           "context": context})


def test_the_verbs_are_in_the_contract_and_need_the_session_only():
    # Owner, 2026-12-12 (#580 Q1): no fresh login, as ADR-0028 D4.
    assert ops_contract.VERBS["mio.settings.state"] is False
    assert ops_contract.VERBS["mio.settings.set"] is False
    assert ops_contract.UI_GET_ROUTES["/api/ops/mio-settings"] == "mio.settings.state"
    assert ops_contract.UI_ROUTES["/api/ops/mio-settings-set"] == "mio.settings.set"
    verbs = opsd.production_verbs(AuditLedger(Path("/nonexistent/ops.jsonl")))
    assert verbs["mio.settings.set"].fresh is False and verbs["mio.settings.state"].recorded is False


def test_the_state_says_what_the_advice_unit_will_use_and_is_not_recorded(tmp_path):
    settings = _mio(tmp_path)
    service, ledger = _service(tmp_path, settings)
    reply = service.handle({"verb": "mio.settings.state", "arguments": {}, "context": CONTEXT})
    assert reply["code"] == "mio_settings_read"
    data = reply["data"]
    assert data["effective"] == {"route": "local", "models": ["qwen3.5:2b", "qwen3:1.7b"], "reason": None}
    assert data["settings"] == {"state": "absent", "route": None, "models": []}
    assert data["pins"]["state"] == "loaded" and [m["name"] for m in data["pins"]["models"]] == [
        "qwen3.5:2b", "qwen3:1.7b"]
    assert data["allowed_models"] == ["qwen3.5:2b", "qwen3:1.7b"]
    assert (data["advice_unit"], data["model_host"], data["external"]) == (
        "not_granted", "not_in_this_build", "not_available")
    assert _events(ledger) == []


@pytest.mark.parametrize("pins,reason", [(None, "no_model_pins"), ("refused", "model_pins_refused")])
def test_the_state_without_usable_pins_says_no_model(tmp_path, pins, reason):
    service, _ = _service(tmp_path, _mio(tmp_path, pins=pins))
    data = service.handle({"verb": "mio.settings.state", "arguments": {}, "context": CONTEXT})["data"]
    assert data["effective"] == {"route": "none", "models": [], "reason": reason}
    assert data["pins"] == {"state": "absent" if pins is None else "refused", "models": []}


def test_a_set_is_recorded_before_and_after_with_the_previous_settings(tmp_path):
    settings = _mio(tmp_path, granted=True)
    service, ledger = _service(tmp_path, settings)
    reply = _set(service, "local", ["qwen3:1.7b"])
    assert reply["code"] == "mio_settings_saved" and reply["request_id"] == "0000000000000001"
    written = settings.settings_path
    assert oct(written.stat().st_mode & 0o777) == "0o640"
    assert json.loads(written.read_text()) == _settings("local", ["qwen3:1.7b"])
    request, result = _events(ledger)
    assert (request["verb"], request["arguments"]) == ("mio.settings.set", {"route": "local", "models": ["qwen3:1.7b"]})
    assert result["result"] == "mio_settings_saved" and result["exit_status"] == "ok"
    assert result["detail"] == {"before": {"state": "absent", "route": None, "models": []},
                                "after": {"route": "local", "models": ["qwen3:1.7b"]}}
    # Undo is the same press with the earlier choice; its record names both.
    _set(service, "none", [])
    assert _events(ledger)[-1]["detail"] == {
        "before": {"state": "loaded", "route": "local", "models": ["qwen3:1.7b"]},
        "after": {"route": "none", "models": []}}
    data = service.handle({"verb": "mio.settings.state", "arguments": {}, "context": CONTEXT})["data"]
    assert data["effective"] == {"route": "none", "models": [], "reason": "model_off_by_operator"}
    assert data["advice_unit"] == "granted"
    assert not any(f.startswith(".settings-") for f in os.listdir(written.parent))


def test_an_older_session_may_set_without_logging_in_again(tmp_path):
    settings = _mio(tmp_path)
    service, ledger = _service(tmp_path, settings)
    old = {"session": CONTEXT["session"], "login_age_s": opsd.FRESH_LOGIN_S + 1}
    assert _set(service, "none", [], old)["code"] == "mio_settings_saved"
    assert settings.settings_path.exists() and _events(ledger)[0]["login_age_s"] == opsd.FRESH_LOGIN_S + 1


@pytest.mark.parametrize("route,models,pins,code", [
    ("external", [], PINS, "mio_external_not_available"),
    ("local", ["qwen3:1.7b"], ModelPins((("qwen3.5:2b", A),)), "mio_model_not_pinned"),
    ("local", ["qwen3.5:0.8b"], PINS, "mio_model_not_pinned"),
    ("local", [], PINS, "mio_model_not_pinned"),
    ("local", ["qwen3.5:2b"], None, "mio_no_pins"),
    ("local", ["qwen3.5:2b"], "refused", "mio_pins_refused"),
])
def test_a_set_that_would_widen_the_pins_is_refused_and_nothing_is_written(tmp_path, route, models, pins, code):
    settings = _mio(tmp_path, pins=pins)
    service, ledger = _service(tmp_path, settings)
    assert _set(service, route, models)["code"] == code
    assert not settings.settings_path.exists()
    assert [e["exit_status"] for e in _events(ledger) if e["event_type"] == "ops.result"] == ["refused"]


@pytest.mark.parametrize("arguments", [
    {}, {"route": "local"}, {"route": "local", "models": ["qwen3.5:2b"], "digest": A},
    {"route": "cloud", "models": []}, {"route": "none", "models": ["qwen3.5:2b"]},
    {"route": "local", "models": "qwen3.5:2b"}, {"route": "local", "models": ["a", "b", "c"]},
    {"route": "local", "models": [{"name": "qwen3.5:2b", "digest": A}]},
])
def test_arguments_outside_the_shape_are_refused_before_any_record(tmp_path, arguments):
    service, ledger = _service(tmp_path, _mio(tmp_path))
    reply = service.handle({"verb": "mio.settings.set", "arguments": arguments, "context": CONTEXT})
    assert reply == {"code": "request_refused"} and _events(ledger) == []


def test_turning_the_model_off_needs_no_pins(tmp_path):
    settings = _mio(tmp_path, pins=None)
    service, _ = _service(tmp_path, settings)
    assert _set(service, "none", [])["code"] == "mio_settings_saved"


def test_a_missing_settings_directory_is_a_failure_that_says_so(tmp_path):
    settings = _mio(tmp_path, directory=False)
    service, ledger = _service(tmp_path, settings)
    assert _set(service, "none", [])["code"] == "mio_settings_not_saved"
    result = _events(ledger)[-1]
    assert result["exit_status"] == "failed" and result["detail"]["after"] is None


def test_a_refused_settings_file_is_said_and_replaced_by_a_set(tmp_path):
    settings = _mio(tmp_path)
    _write_settings(settings.settings_path, "{not json")
    service, _ = _service(tmp_path, settings)
    data = service.handle({"verb": "mio.settings.state", "arguments": {}, "context": CONTEXT})["data"]
    assert data["settings"]["state"] == "refused"
    assert data["effective"] == {"route": "none", "models": [], "reason": "model_settings_refused"}
    assert _set(service, "local", ["qwen3.5:2b"])["code"] == "mio_settings_saved"
    data = service.handle({"verb": "mio.settings.state", "arguments": {}, "context": CONTEXT})["data"]
    assert data["effective"]["models"] == ["qwen3.5:2b"]


def test_the_operations_service_and_the_advice_unit_agree_on_the_file(tmp_path):
    """What az-opsd writes is what the advice unit reads, through the same narrowing."""
    settings = _mio(tmp_path)
    service, _ = _service(tmp_path, settings)
    _set(service, "local", ["qwen3:1.7b", "qwen3.5:2b"])
    read = read_settings(settings.settings_path, owner_ok=_anyone)
    assert narrow(PINS, read).names() == ("qwen3:1.7b", "qwen3.5:2b")


def test_az_opsd_reaches_no_model():
    import ast

    runtime = REPO / "runtime" / "src" / "azazel_nexus_runtime"
    for name in ("ops_mio.py", "mio_model_settings.py"):
        tree = ast.parse((runtime / name).read_text(encoding="utf-8"))
        imports = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        imports |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        assert not imports & {"http", "http.client", "socket", "urllib", ".mio_model_transport", "subprocess"}


# -- where the file lives ----------------------------------------------------------------


def test_the_settings_leaf_is_azops_s_and_readable_only_by_the_advice_unit_s_group():
    from azazel_nexus.layout import spec_for
    from azazel_nexus_runtime.hardening import OPS_MIO_SETTINGS, OPS_PROFILES, PROFILES, render_unit

    assert OPS_MIO_SETTINGS == mio_model_settings.SETTINGS_DIRECTORY
    spec = spec_for(OPS_MIO_SETTINGS)
    assert (spec.mode, spec.owner, spec.group) == (0o2750, "azops", "azmioadvice")
    install = (REPO / "packaging" / "install.sh").read_text(encoding="utf-8")
    assert f"make_owned_dir 2750 azops azmioadvice {OPS_MIO_SETTINGS}\n" in install
    (ops,) = OPS_PROFILES
    assert f"ReadWritePaths=-{OPS_MIO_SETTINGS}" in render_unit(ops).splitlines()
    advice = next(p for p in PROFILES if p.unit == "azazel-mio-advised.service")
    # The advice unit only reads it: through its primary group, never a write path.
    assert OPS_MIO_SETTINGS not in advice.read_write_paths + advice.optional_read_write_paths
    # The pins stay root's: neither unit may write /etc.
    assert not any(p.startswith("/etc") for p in ops.read_write_paths + ops.optional_read_write_paths)


def test_the_operations_profile_pins_the_settings_leaf():
    from dataclasses import replace

    from azazel_nexus_runtime.hardening import OPS_PROFILES

    (ops,) = OPS_PROFILES
    for paths in ((), ("/etc/azazel/mio-advice",), (ops.optional_read_write_paths[0], "/var/lib/azazel/state/mio-advice")):
        with pytest.raises(ValueError):
            replace(ops, optional_read_write_paths=paths)
