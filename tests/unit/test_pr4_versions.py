"""The versions PR4 bumped, read by the build before and by this one (ADR-0016).

PR4 removed the local model path's fields from the status read model and its
operator view. ADR-0007 D6 makes each removal a new version: PR4 used `status-view/3`
and `operator-view/3`. entryd's snapshot keeps `mio-status/v2`: its shape did
not change.

- **The build before refuses this build's output.** Its `ui_model` is kept
  verbatim in `tests/fixtures/pre-pr4-readers/` (from `6d0acdf`) and run here
  with that build's own constants.
- **This build reads exactly the version it lists**, and refuses `/2`.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
FROZEN = REPO / "tests" / "fixtures" / "pre-pr4-readers"
FROZEN_SHA256 = {
    "status_view.py.txt": "8d8d73dbcd12427b8adbb5bd8c7809c18c4cf0bd2c62d35d0aa2b8296dbbe8c8",
    "ui_model.py.txt": "f267cefa8bdf8feb5444a49544188b3802e39c18bf83b3318c2f33eb17b699d9",
}
PACKAGE = "pre_pr4_readers"
ORIGIN = {"kind": "test"}


def _constants(name: str, wanted) -> dict:
    """Module-level constants of a frozen file, read as values, never run."""
    tree = ast.parse((FROZEN / name).read_text(encoding="utf-8"))
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id in wanted:
            found[node.targets[0].id] = ast.literal_eval(node.value)
    assert set(found) == set(wanted), (name, set(wanted) - set(found))
    return found


@pytest.fixture(scope="module")
def old():
    """The build before's `ui_model`, with its own read model version."""
    package = types.ModuleType(PACKAGE)
    package.__path__ = []
    view = types.ModuleType(f"{PACKAGE}.status_view")
    view.__dict__.update(_constants("status_view.py.txt", ("SCHEMA", "AUTHORITY")))
    added = {PACKAGE: package, f"{PACKAGE}.status_view": view}
    saved = {name: sys.modules.get(name) for name in [*added, f"{PACKAGE}.ui_model"]}
    sys.modules.update(added)
    try:
        spec = importlib.util.spec_from_loader(f"{PACKAGE}.ui_model", loader=None)
        module = importlib.util.module_from_spec(spec)
        module.__package__ = PACKAGE
        sys.modules[spec.name] = module
        source = (FROZEN / "ui_model.py.txt").read_text(encoding="utf-8")
        exec(compile(source, "<6d0acdf:ui_model.py>", "exec"), module.__dict__)
        yield types.SimpleNamespace(view_schema=view.SCHEMA, ui_model=module)
    finally:
        for name, value in saved.items():
            if value is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = value


def test_the_frozen_readers_are_the_old_builds():
    got = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
           for p in sorted(FROZEN.glob("*.py.txt"))}
    assert got == FROZEN_SHA256


def test_the_versions_moved(old):
    from azazel_nexus import operator_snapshots, operator_view_source, status_view, ui_model

    assert old.view_schema == "azazel-nexus/status-view/2"
    assert status_view.SCHEMA == "azazel-nexus/status-view/4"
    assert old.ui_model.OPERATOR_VIEW_SCHEMA == "azazel-nexus/status-view/operator-view/2"
    assert operator_view_source.SCHEMA == ui_model.OPERATOR_VIEW_SCHEMA \
        == "azazel-nexus/status-view/operator-view/3"
    # The snapshot's shape did not change, so neither did its version.
    assert operator_snapshots.MIO_SCHEMA == "azazel-nexus/mio-status/v2"


@pytest.fixture
def new_view(tmp_path, monkeypatch):
    import test_status_view

    _code, out, _err = test_status_view.run_scenario("loop", tmp_path, monkeypatch,
                                                      json_flag=True)
    return json.loads(out)


def test_the_old_ui_refuses_this_builds_read_model(old, new_view):
    from azazel_nexus import ui_model

    assert new_view["schema"] == "azazel-nexus/status-view/4"
    refused = old.ui_model.project(new_view, origin=ORIGIN, served_at="t")
    assert refused["read_model"] == {"status": "unavailable",
                                     "reason_code": "read_model_refused"}
    read = ui_model.project(new_view, origin=ORIGIN, served_at="t")
    assert read["read_model"]["status"] == "read"
    assert "operator_view" in read["sections"]


def test_the_old_ui_does_not_show_this_builds_operator_view(old, new_view):
    section = new_view["sections"]["operator_view"]
    assert section["schema"] == "azazel-nexus/status-view/operator-view/3"
    assert set(section["inputs"]) == {"core_reserve", "mio_entry_record"}
    assert old.ui_model._operator_view(section) is None
    framed = dict(new_view, schema=old.view_schema)
    model = old.ui_model.project(framed, origin=ORIGIN, served_at="t")
    assert model["pending"]["operator_view"] == "section_version_unsupported"
    assert "operator_view" not in model["sections"]


def test_this_build_refuses_the_old_versions():
    from azazel_nexus import ui_model

    for schema in ("azazel-nexus/status-view/1", "azazel-nexus/status-view/2",
                   "azazel-nexus/status-view/3"):
        model = ui_model.project({"schema": schema, "sections": {}},
                                 origin=ORIGIN, served_at="t")
        assert model["read_model"]["reason_code"] == "read_model_refused"
    for schema in ("azazel-nexus/status-view/operator-view/1",
                   "azazel-nexus/status-view/operator-view/2"):
        assert ui_model._operator_view({"schema": schema}) is None
