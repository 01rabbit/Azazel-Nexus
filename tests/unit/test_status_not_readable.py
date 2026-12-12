"""#553 item 3: a snapshot leaf this account may not open is said in plain words.

The operator leaves are `2750 <writer>:azazel-operator`. An account outside
that group got `unavailable (snapshot absent or refused)`, the same words as
a missing file, so a missing group membership looked like a stopped daemon.
The reason now comes from the errno of the one read status already makes;
a missing or damaged file keeps its old words. Root opens everything, so the
permission cases are skipped when the suite runs as root.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest

from azazel_nexus import edge_loop_status
from azazel_nexus import runtime_paths as paths
from azazel_nexus import status_view
from azazel_nexus.cli import main
from test_operator_snapshots import NOW, SECTIONS, _place, _raw
from test_status_view import _argv, _loop

needs_non_root = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="root opens a 0000 directory; the permission case needs another account")


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setenv("AZAZEL_ROOT", str(tmp_path))
    return tmp_path


@pytest.fixture
def locked():
    """Directories closed to this account; reopened so tmp_path can be removed."""
    closed = []

    def lock(directory: Path) -> None:
        directory.chmod(0)
        closed.append(directory)
    yield lock
    for directory in closed:
        directory.chmod(0o755)


def _reader(raw: bytes):
    return json.loads(raw)


def test_the_reason_is_the_errno_of_the_one_read(tmp_path):
    missing = tmp_path / "missing.json"
    assert edge_loop_status.read_snapshot_or_reason(missing, _reader, 100) == (
        None, "snapshot_absent_or_refused")
    broken = tmp_path / "broken.json"
    broken.write_bytes(b'{"x":')
    assert edge_loop_status.read_snapshot_or_reason(broken, _reader, 100) == (
        None, "snapshot_absent_or_refused")
    directory = tmp_path / "a-directory"
    directory.mkdir()
    assert edge_loop_status.read_snapshot_or_reason(directory, _reader, 100) == (
        None, "snapshot_absent_or_refused")
    good = tmp_path / "good.json"
    good.write_bytes(b'{"x": 1}')
    assert edge_loop_status.read_snapshot_or_reason(good, _reader, 100) == ({"x": 1}, None)
    assert edge_loop_status.read_snapshot(good, _reader, 100) == {"x": 1}


def test_a_refusing_reader_is_refused_not_unreadable(tmp_path):
    good = tmp_path / "good.json"
    good.write_bytes(b'{"x": 1}')
    assert edge_loop_status.read_snapshot_or_reason(good, lambda raw: None, 100) == (
        None, "snapshot_absent_or_refused")


@needs_non_root
def test_a_closed_leaf_is_not_readable(tmp_path, locked):
    leaf = tmp_path / "leaf"
    leaf.mkdir()
    (leaf / "status.json").write_bytes(b'{"x": 1}')
    locked(leaf)
    assert edge_loop_status.read_snapshot_or_reason(leaf / "status.json", _reader, 100) == (
        None, "snapshot_not_readable")
    assert edge_loop_status.read_snapshot(leaf / "status.json", _reader, 100) is None


@needs_non_root
@pytest.mark.parametrize("kind", sorted(SECTIONS))
def test_an_operator_snapshot_section_says_not_readable(root, locked, kind):
    where, section, build, _ = SECTIONS[kind]
    _place(where(), _raw(build()))
    locked(where().parent)
    value = section(NOW)
    assert (value["status"], value["reason_code"]) == ("unavailable", "snapshot_not_readable")
    assert value["source"]["reason_code"] == "snapshot_not_readable"
    assert value["snapshot"] is None


def test_the_new_word_is_in_the_vocabulary_and_labelled():
    assert "snapshot_not_readable" in status_view.REASON_CODES
    labels = json.loads((Path(__file__).resolve().parents[2] / "runtime/src/azazel_nexus_runtime"
                         / "ui_static/labels.json").read_text())
    assert "snapshot_not_readable" in labels["reasons"]


@needs_non_root
def test_status_names_the_missing_group_for_a_closed_loop_leaf(tmp_path, monkeypatch, locked):
    _loop(tmp_path, monkeypatch)
    locked(Path(paths.edge_intake_status_path()).parent)
    argv = _argv(tmp_path)
    out = io.StringIO()
    assert main([*argv, "--json"], out=out) == 0
    loop = json.loads(out.getvalue())["sections"]["edge_loop"]
    assert (loop["intake"]["status"], loop["intake"]["reason_code"]) == (
        "unavailable", "snapshot_not_readable")
    # The other two leaves were readable and are shown as before.
    assert loop["explainer"]["snapshot"] is not None
    assert loop["recent"]["snapshot"] is not None

    out = io.StringIO()
    assert main(argv, out=out) == 0
    text = out.getvalue()
    assert ("    intake: unavailable (not readable by this account; "
            "add it to the azazel-operator group)") in text
    assert "intake: unavailable (snapshot absent or refused)" not in text


def test_status_keeps_the_old_words_for_a_missing_loop_leaf(tmp_path, monkeypatch):
    _loop(tmp_path, monkeypatch)
    Path(paths.edge_intake_status_path()).unlink()
    out = io.StringIO()
    assert main(_argv(tmp_path), out=out) == 0
    text = out.getvalue()
    assert "    intake: unavailable (snapshot absent or refused)" in text
    assert "not readable by this account" not in text


@needs_non_root
def test_status_text_adds_the_hint_under_an_operator_snapshot(tmp_path, monkeypatch, locked):
    _loop(tmp_path, monkeypatch)
    _place(Path(paths.units_status_path()), _raw(SECTIONS["units"][2]()))
    locked(Path(paths.units_status_path()).parent)
    out = io.StringIO()
    assert main(_argv(tmp_path), out=out) == 0
    lines = out.getvalue().splitlines()
    index = next(i for i, line in enumerate(lines)
                 if line.startswith("    unit states (units-observe):"))
    assert "(snapshot_not_readable)" in lines[index]
    assert lines[index + 1] == ("        not readable by this account; "
                                "add it to the azazel-operator group")


@needs_non_root
def test_status_names_the_missing_group_for_a_closed_audit_leaf(tmp_path, monkeypatch, locked):
    _loop(tmp_path, monkeypatch)
    locked(Path(paths.audit_status_path()).parent)
    argv = _argv(tmp_path)
    out = io.StringIO()
    assert main([*argv, "--json"], out=out) == 0
    audit = next(h for h in json.loads(out.getvalue())["sections"]["health"]
                 if h["subject"] == "audit")
    assert (audit["status"], audit["reason_code"]) == ("unknown", "snapshot_not_readable")
    assert audit["source"]["reason_code"] == "snapshot_not_readable"
    assert audit["capacity"] is None

    out = io.StringIO()
    assert main(argv, out=out) == 0
    text = out.getvalue()
    assert ("    audit: unknown -- auditd status snapshot not readable by this account; "
            "add it to the azazel-operator group; audit capacity unknown; "
            "audit ledger not inspected") in text
    assert "no readable auditd status snapshot" not in text


def test_status_keeps_the_old_words_for_a_missing_audit_leaf(tmp_path, monkeypatch):
    _loop(tmp_path, monkeypatch)
    Path(paths.audit_status_path()).unlink()
    argv = _argv(tmp_path)
    out = io.StringIO()
    assert main([*argv, "--json"], out=out) == 0
    audit = next(h for h in json.loads(out.getvalue())["sections"]["health"]
                 if h["subject"] == "audit")
    assert audit["reason_code"] == "snapshot_absent_or_refused"
    out = io.StringIO()
    assert main(argv, out=out) == 0
    text = out.getvalue()
    assert "    audit: unknown -- no readable auditd status snapshot" in text
    assert "not readable by this account" not in text
