"""The versions PR3b bumped, read by the build before and by this one (ADR-0014).

PR3b removed the remote route's fields from the status read model, its
operator view and entryd's snapshot. ADR-0007 D6 makes each removal a new
version: `status-view/2`, `operator-view/2`, `mio-status/v2`.

Two directions are checked:

- **The build before refuses this build's output.** Its readers are kept
  verbatim in `tests/fixtures/pre-pr3b-readers/` (from `fbd6d87`) and run here
  with that build's own constants, against what this build writes.
- **This build reads exactly the versions it lists.** `status-view/2` and
  `operator-view/2` only; `mio-status/v2` in this build's shape and `v1` in
  the older build's shape, and nothing in between.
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
FROZEN = REPO / "tests" / "fixtures" / "pre-pr3b-readers"
FROZEN_SHA256 = {
    "mio_status.py.txt": "4be915bb0d5f841dbf11569d5cd34932d22bace8e2c10571f70afd728c98a900",
    "operator_snapshots.py.txt": "0958f5f989da62663d8ef2a5e08f18d6b9461937b24dc46cac7867028965dd9f",
    "status_view.py.txt": "8697ed83fbbf0876c67f34516a83c9b907085e9a354369ca197c7a8eb2d0fd97",
    "ui_model.py.txt": "27dd9982961fd53621e8e423f1cf3a35c46d8d5c24c4bb5daa8c216385a390d2",
}
PACKAGE = "pre_pr3b_readers"
NOW = 1_796_205_600.0
ORIGIN = {"kind": "test"}


def _constants(name: str, wanted) -> dict:
    """Module-level constants of a frozen file, read as values, never run."""
    tree = ast.parse((FROZEN / name).read_text(encoding="utf-8"))
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id in wanted:
            value = node.value
            if isinstance(value, ast.Call) and getattr(value.func, "id", None) == "frozenset":
                found[node.targets[0].id] = frozenset(ast.literal_eval(value.args[0]))
            else:
                found[node.targets[0].id] = ast.literal_eval(value)
    assert set(found) == set(wanted), (name, set(wanted) - set(found))
    return found


@pytest.fixture(scope="module")
def old():
    """The build before's `ui_model` and `operator_snapshots`, with its own constants."""
    from azazel_nexus import capability, edge_package

    package = types.ModuleType(PACKAGE)
    package.__path__ = []
    view = types.ModuleType(f"{PACKAGE}.status_view")
    view.__dict__.update(_constants("status_view.py.txt", ("SCHEMA", "AUTHORITY")))
    mio = types.ModuleType(f"{PACKAGE}.mio_status")
    mio.__dict__.update(_constants("mio_status.py.txt",
                                   ("HEALTH_REASONS", "RESOURCE_REASONS", "TOPOLOGY_REASONS")))
    added = {PACKAGE: package, f"{PACKAGE}.status_view": view, f"{PACKAGE}.mio_status": mio,
             f"{PACKAGE}.capability": capability, f"{PACKAGE}.edge_package": edge_package}
    loaded = {}
    saved = {name: sys.modules.get(name) for name in
             list(added) + [f"{PACKAGE}.ui_model", f"{PACKAGE}.operator_snapshots"]}
    sys.modules.update(added)
    try:
        for name in ("ui_model", "operator_snapshots"):
            spec = importlib.util.spec_from_loader(f"{PACKAGE}.{name}", loader=None)
            module = importlib.util.module_from_spec(spec)
            module.__package__ = PACKAGE
            sys.modules[spec.name] = module
            source = (FROZEN / f"{name}.py.txt").read_text(encoding="utf-8")
            exec(compile(source, f"<fbd6d87:{name}.py>", "exec"), module.__dict__)
            loaded[name] = module
        yield types.SimpleNamespace(view_schema=view.SCHEMA, **loaded)
    finally:
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module


def test_the_frozen_readers_are_the_old_builds():
    got = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
           for p in sorted(FROZEN.glob("*.py.txt"))}
    assert got == FROZEN_SHA256


def test_the_versions_moved(old):
    from azazel_nexus import operator_snapshots, operator_view_source, status_view, ui_model

    assert old.view_schema == "azazel-nexus/status-view/1"
    # PR3b moved these to /2; PR4 (ADR-0016) to /3 (`test_pr4_versions.py`).
    assert status_view.SCHEMA == "azazel-nexus/status-view/3"
    assert old.ui_model.OPERATOR_VIEW_SCHEMA == "azazel-nexus/status-view/operator-view/1"
    assert operator_view_source.SCHEMA == ui_model.OPERATOR_VIEW_SCHEMA \
        == "azazel-nexus/status-view/operator-view/3"
    assert old.operator_snapshots.MIO_SCHEMA == "azazel-nexus/mio-status/v1"
    assert operator_snapshots.MIO_SCHEMA == "azazel-nexus/mio-status/v2"
    assert operator_snapshots.MIO_SCHEMAS == ("azazel-nexus/mio-status/v1",
                                              "azazel-nexus/mio-status/v2")


# -- this build's output, read by the build before ---------------------------


@pytest.fixture
def new_view(tmp_path, monkeypatch):
    import test_status_view

    _code, out, _err = test_status_view.run_scenario("loop", tmp_path, monkeypatch,
                                                      json_flag=True)
    return json.loads(out)


def test_the_old_ui_refuses_this_builds_read_model(old, new_view):
    from azazel_nexus import ui_model

    assert new_view["schema"] == "azazel-nexus/status-view/3"
    refused = old.ui_model.project(new_view, origin=ORIGIN, served_at="t")
    assert refused["read_model"] == {"status": "unavailable",
                                     "reason_code": "read_model_refused"}
    assert set(refused["pending"].values()) == {"read_model_unavailable"}
    # This build reads it, operator view included.
    read = ui_model.project(new_view, origin=ORIGIN, served_at="t")
    assert read["read_model"]["status"] == "read"
    assert "operator_view" in read["sections"]


def test_the_old_ui_does_not_show_this_builds_operator_view(old, new_view):
    section = new_view["sections"]["operator_view"]
    assert section["schema"] == "azazel-nexus/status-view/operator-view/3"
    assert "remote_consent" not in section["inputs"]
    assert old.ui_model._operator_view(section) is None
    # Inside a read model the old UI could read, the section is pending.
    framed = dict(new_view, schema=old.view_schema)
    model = old.ui_model.project(framed, origin=ORIGIN, served_at="t")
    assert model["pending"]["operator_view"] == "section_version_unsupported"
    assert "operator_view" not in model["sections"]


def _snapshot(module, reasons, **extra) -> bytes:
    value = module.mio_snapshot({"state": "CORE", "reasons": reasons},
                                "2026-12-02T09:50:22+00:00", uncertain=False, written_at=NOW)
    value.update(extra)
    return json.dumps(value).encode()


CURRENT = {"profile": "LITE", "resource": "core_reserve_unmeasured",
           "health": {"local": "not_admitted"}}
RETIRED = {"profile": "LITE", "resource": "core_reserve_unmeasured", "trust": "not-checked",
           "topology": "no_verified_egress",
           "health": {"local": "not_admitted", "remote": "unavailable"}}


def test_the_old_reader_refuses_this_builds_snapshot(old):
    from azazel_nexus import operator_snapshots as snap

    written = _snapshot(snap, CURRENT)
    assert json.loads(written)["schema"] == snap.MIO_SCHEMA
    assert old.operator_snapshots.read_mio_status(written) is None
    # Even before any record (no reasons to disagree on), the version refuses.
    empty = json.dumps(snap.mio_snapshot(None, None, uncertain=False, written_at=NOW)).encode()
    assert old.operator_snapshots.read_mio_status(empty) is None
    # And the old reader still reads what the old writer wrote.
    assert old.operator_snapshots.read_mio_status(_snapshot(old.operator_snapshots, RETIRED))


# -- the versions this build reads -------------------------------------------


def test_this_build_reads_v2_in_its_shape_only():
    from azazel_nexus import operator_snapshots as snap

    read = snap.read_mio_status(_snapshot(snap, CURRENT))
    assert read["schema"] == snap.MIO_SCHEMA and read["reasons"] == CURRENT
    # The older shape under the new version is refused.
    retired = json.loads(_snapshot(snap, CURRENT))
    retired["reasons"] = RETIRED
    assert snap.read_mio_status(json.dumps(retired).encode()) is None


def test_this_build_reads_v1_in_the_old_shape_only(old):
    from azazel_nexus import operator_snapshots as snap

    old_file = _snapshot(old.operator_snapshots, RETIRED)
    read = snap.read_mio_status(old_file)
    assert read["schema"] == snap.MIO_SCHEMA_V1
    assert read["reasons"] == CURRENT
    assert "remote" not in json.dumps(read) and "topology" not in json.dumps(read)
    # The new shape under the old version is refused: v1 never had it.
    relabelled = json.loads(_snapshot(snap, CURRENT))
    relabelled["schema"] = snap.MIO_SCHEMA_V1
    assert snap.read_mio_status(json.dumps(relabelled).encode()) is None
    # A v1 file before any record carries no reasons and reads as unrecorded.
    empty = json.loads(json.dumps(snap.mio_snapshot(None, None, uncertain=False,
                                                    written_at=NOW)))
    empty["schema"] = snap.MIO_SCHEMA_V1
    assert snap.read_mio_status(json.dumps(empty).encode())["recorded"] is False
    # Any other version is refused.
    other = json.loads(_snapshot(snap, CURRENT))
    other["schema"] = "azazel-nexus/mio-status/v3"
    assert snap.read_mio_status(json.dumps(other).encode()) is None


def test_this_build_refuses_a_v1_read_model():
    from azazel_nexus import ui_model

    model = ui_model.project({"schema": "azazel-nexus/status-view/1", "sections": {}},
                             origin=ORIGIN, served_at="t")
    assert model["read_model"]["reason_code"] == "read_model_refused"
    old_section = {"schema": "azazel-nexus/status-view/operator-view/1"}
    assert ui_model._operator_view(old_section) is None
