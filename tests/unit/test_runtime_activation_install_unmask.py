"""The installer's note of removed persistent masks (ADR-0025)."""

import json
import os
import re
from pathlib import Path

import pytest
from azazel_nexus_runtime import activated
from azazel_nexus_runtime.activation_install_unmask import (
    INSTALL_UNMASK_NOTE,
    INSTALL_UNMASK_SCHEMA,
    InstallUnmaskRefused,
    consume_install_unmask,
    read_install_unmask,
)
from azazel_nexus_runtime.activation_markers import GRANTABLE_UNITS

REPO = Path(__file__).resolve().parents[2]
NOW = "2026-12-11T00:00:00Z"
UID = os.getuid()


def _note(root, document, mode=0o600):
    path = root / INSTALL_UNMASK_NOTE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(document if isinstance(document, str) else json.dumps(document))
    path.chmod(mode)
    return path


def test_no_note_reads_as_none(tmp_path):
    assert read_install_unmask(tmp_path, owner_uid=UID) is None


def test_the_installers_note_reads_as_its_sorted_units(tmp_path):
    _note(tmp_path, {"schema": INSTALL_UNMASK_SCHEMA,
                     "units": ["azazel-mio-entryd.service", "azazel-edge-core.service"]})
    assert read_install_unmask(tmp_path, owner_uid=UID) == [
        "azazel-edge-core.service", "azazel-mio-entryd.service"]


@pytest.mark.parametrize("document, label", [
    ("not json", "malformed"),
    ({"schema": INSTALL_UNMASK_SCHEMA}, "malformed"),
    ({"schema": INSTALL_UNMASK_SCHEMA, "units": [], }, "malformed"),
    ({"schema": INSTALL_UNMASK_SCHEMA, "units": ["azazel-mio-entryd.service"] * 2}, "malformed"),
    ({"schema": INSTALL_UNMASK_SCHEMA, "units": ["azazel-mio-entryd.service"], "at": 1}, "malformed"),
    ({"schema": "other/v1", "units": ["azazel-mio-entryd.service"]}, "unknown_schema"),
    ({"schema": INSTALL_UNMASK_SCHEMA, "units": ["azazel-auditd.service"]}, "unit_not_grantable"),
    ({"schema": INSTALL_UNMASK_SCHEMA, "units": ["sshd.service"]}, "unit_not_grantable"),
])
def test_a_note_the_installer_did_not_write_is_refused(tmp_path, document, label):
    _note(tmp_path, document)
    with pytest.raises(InstallUnmaskRefused) as raised:
        read_install_unmask(tmp_path, owner_uid=UID)
    assert raised.value.label == label


def test_a_note_owned_by_another_account_or_writable_by_others_is_refused(tmp_path):
    document = {"schema": INSTALL_UNMASK_SCHEMA, "units": ["azazel-mio-entryd.service"]}
    _note(tmp_path, document)
    with pytest.raises(InstallUnmaskRefused, match="not_a_root_file"):
        read_install_unmask(tmp_path, owner_uid=UID + 1)
    _note(tmp_path, document, mode=0o622)
    with pytest.raises(InstallUnmaskRefused, match="not_a_root_file"):
        read_install_unmask(tmp_path, owner_uid=UID)


def test_a_symlinked_note_is_refused(tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"schema": INSTALL_UNMASK_SCHEMA,
                                  "units": ["azazel-mio-entryd.service"]}))
    note = tmp_path / INSTALL_UNMASK_NOTE
    note.parent.mkdir(parents=True)
    note.symlink_to(target)
    with pytest.raises(InstallUnmaskRefused, match="not_a_root_file"):
        read_install_unmask(tmp_path, owner_uid=UID)


def test_consuming_an_absent_note_is_not_an_error(tmp_path):
    consume_install_unmask(tmp_path)


class _Ledger:
    def __init__(self, fail=False):
        self.events, self.fail = [], fail

    def append(self, event):
        if self.fail:
            raise OSError("ledger unavailable")
        self.events.append(event)


class _Daemon:
    def __init__(self, ledger):
        self.ledger = ledger

    def _record(self, event):
        self.ledger.events.append(event)


def test_the_pass_records_the_units_and_then_deletes_the_note(tmp_path):
    note = _note(tmp_path, {"schema": INSTALL_UNMASK_SCHEMA,
                            "units": ["azazel-mio-entryd.service"]})
    daemon = _Daemon(_Ledger())
    activated._record_install_unmask(daemon, root=tmp_path, now=NOW, actor="azazel-activated")
    assert daemon.ledger.events == [{
        "event_type": "activation.install_unmask_recorded",
        "units": ["azazel-mio-entryd.service"], "occurred_at": NOW,
        "actor": "azazel-activated"}]
    assert not note.exists()


def test_an_unwritable_ledger_leaves_the_note_for_the_next_pass(tmp_path):
    note = _note(tmp_path, {"schema": INSTALL_UNMASK_SCHEMA,
                            "units": ["azazel-mio-entryd.service"]})
    activated._record_install_unmask(_Daemon(_Ledger(fail=True)), root=tmp_path,
                                     now=NOW, actor="azazel-activated")
    assert note.exists()


def test_a_refused_note_is_recorded_with_a_fixed_label_and_left_in_place(tmp_path):
    note = _note(tmp_path, {"schema": INSTALL_UNMASK_SCHEMA, "units": ["sshd.service"]})
    daemon = _Daemon(_Ledger())
    activated._record_install_unmask(daemon, root=tmp_path, now=NOW, actor="azazel-activated")
    assert daemon.ledger.events == [{
        "event_type": "activation.install_unmask_refused", "reason": "unit_not_grantable",
        "occurred_at": NOW, "actor": "azazel-activated"}]
    assert note.exists()


def test_no_note_records_nothing(tmp_path):
    daemon = _Daemon(_Ledger())
    activated._record_install_unmask(daemon, root=tmp_path, now=NOW, actor="azazel-activated")
    assert daemon.ledger.events == []


def _installer():
    return (REPO / "packaging" / "install.sh").read_text(encoding="utf-8")


def test_the_installers_grantable_units_are_the_controllers():
    found = re.search(r'^GRANTABLE_UNITS="([^"]+)"$', _installer(), flags=re.MULTILINE)
    assert found and set(found.group(1).split()) == GRANTABLE_UNITS


def test_the_installer_enables_and_runtime_masks_the_grantable_units_only():
    script = _installer()
    assert 'systemctl enable "$unit"\n    systemctl mask --runtime "$unit"' in script
    persistent = set(re.findall(r"^systemctl mask (\S+)$", script, flags=re.MULTILINE))
    assert persistent == {"azazel-commissiond.service", "azazel-auditd.service",
                          "azazel-watchdog.service"}
    assert not persistent & GRANTABLE_UNITS


def test_a_rerun_lifts_the_runtime_mask_only_for_the_enable():
    """`systemctl enable` refuses a runtime-masked unit, and a re-run of the
    installer finds the mask it, or a withholding pass, left in /run."""
    script = _installer()
    loop = script[script.index("for unit in $GRANTABLE_UNITS; do\n    if [ \"$(readlink"):]
    loop = loop[:loop.index("\ndone\n")]
    lines = [line.strip() for line in loop.splitlines()]
    assert lines.index('systemctl unmask --runtime "$unit"') < lines.index('systemctl enable "$unit"')
    assert lines.index('systemctl enable "$unit"') < lines.index('systemctl mask --runtime "$unit"')
    assert '"/run/systemd/system/$unit"' in loop
    assert "/etc/systemd/system" not in loop


def test_the_installer_writes_the_note_the_controller_reads():
    script = _installer()
    assert "/" + INSTALL_UNMASK_NOTE in script
    assert '"schema":"' + INSTALL_UNMASK_SCHEMA + '"' in script
    assert script.index('rm -f "$link"') < script.index('systemctl enable "$unit"')
