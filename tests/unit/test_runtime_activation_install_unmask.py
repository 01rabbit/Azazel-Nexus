"""The installer's note of removed persistent masks (ADR-0025)."""

import json
import os
import re
import subprocess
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
    assert 'systemctl enable "$unit"\n        systemctl mask --runtime "$unit"' in script
    persistent = set(re.findall(r"^systemctl mask (\S+)$", script, flags=re.MULTILINE))
    assert persistent == {"azazel-commissiond.service", "azazel-auditd.service",
                          "azazel-watchdog.service"}
    assert not persistent & GRANTABLE_UNITS


def _mask_loop():
    script = _installer()
    start = script.index("ACTIVATION_RUN=/run/azazel-activation\n")
    end = script.index("\n# Resolve this fixed rule name")
    return script[start:end]


def test_a_rerun_lifts_the_runtime_mask_only_for_the_enable():
    """`systemctl enable` refuses a runtime-masked unit, and a re-run of the
    installer finds the mask it, or a withholding pass, left in /run."""
    loop = _mask_loop()
    branch = loop[loop.index('= /dev/null ]; then'):loop.index("elif granted_this_boot")]
    lines = [line.strip() for line in branch.splitlines()]
    assert lines.index('systemctl unmask --runtime "$unit"') < lines.index('systemctl enable "$unit"')
    assert lines.index('systemctl enable "$unit"') < lines.index('systemctl mask --runtime "$unit"')
    assert "RUNTIME_UNIT_DIR=/run/systemd/system\n" in loop
    assert "/etc/systemd/system" not in loop


def test_the_installer_reads_the_marker_where_the_controller_writes_it():
    from azazel_nexus.activation_pass_summary import PASS_SUMMARY_FILE
    from azazel_nexus.grant_marker import GRANT_MARKER_DIRECTORY
    loop = _mask_loop()
    assert GRANT_MARKER_DIRECTORY == "/run/azazel-activation/granted"
    assert 'marker="$ACTIVATION_RUN/granted/$1"' in loop
    assert f'summary="$ACTIVATION_RUN/{PASS_SUMMARY_FILE}"' in loop
    assert "MARKER_OWNER=0\n" in loop


_FAKE_SYSTEMCTL = """#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$1 $2" in
    "mask --runtime") ln -sf /dev/null "$FAKE_RUNTIME/$3" ;;
    "unmask --runtime") rm -f "$FAKE_RUNTIME/$3" ;;
    "enable "*)
        if [ "$(readlink "$FAKE_RUNTIME/$2")" = /dev/null ]; then
            echo "Unit $2 is masked." >&2; exit 1
        fi ;;
esac
"""

BOOT = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"
MASKED, GRANTED, FRESH = ("azazel-mio-entryd.service", "azazel-edge-core.service",
                          "azazel-knowledge-lited.service")


def _run_loop(tmp_path, *, units, masked=(), markers=(), summary_boot=BOOT,
              changed=()):
    run = tmp_path / "run"
    runtime = run / "systemd" / "system"
    activation = run / "azazel-activation"
    granted = activation / "granted"
    for directory in (runtime, granted):
        directory.mkdir(parents=True, exist_ok=True)
    for unit in masked:
        (runtime / unit).symlink_to("/dev/null")
    for unit in markers:
        (granted / unit).write_bytes(b"")
    if summary_boot is not None:
        (activation / "last-pass").write_text(json.dumps(
            {"schema": "azazel-nexus/activation-pass/v1", "boot_id": summary_boot,
             "granted": sorted(markers)}, separators=(",", ":")))
    boot_id = tmp_path / "boot_id"
    boot_id.write_text(BOOT + "\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "systemctl"
    fake.write_text(_FAKE_SYSTEMCTL)
    fake.chmod(0o755)
    log = tmp_path / "systemctl.log"
    log.write_text("")
    loop = _mask_loop()
    loop = loop.replace("ACTIVATION_RUN=/run/azazel-activation\n",
                        f"ACTIVATION_RUN={activation}\n")
    loop = loop.replace("RUNTIME_UNIT_DIR=/run/systemd/system\n",
                        f"RUNTIME_UNIT_DIR={runtime}\n")
    loop = loop.replace("BOOT_ID_FILE=/proc/sys/kernel/random/boot_id\n",
                        f"BOOT_ID_FILE={boot_id}\n")
    loop = loop.replace("MARKER_OWNER=0\n", f"MARKER_OWNER={UID}\n")
    prelude = (f'set -eu\nGRANTABLE_UNITS="{" ".join(units)}"\n'
               f'CHANGED_GRANTABLE=" {" ".join(changed)}"\n')
    result = subprocess.run(
        ["/bin/sh", "-c", prelude + loop], capture_output=True, text=True, check=True,
        env={"PATH": f"{bin_dir}:/usr/bin:/bin", "FAKE_LOG": str(log),
             "FAKE_RUNTIME": str(runtime)})
    state = {unit: os.path.islink(runtime / unit)
             and os.readlink(runtime / unit) == "/dev/null" for unit in units}
    return state, log.read_text().splitlines(), result.stdout


def test_a_masked_unit_is_masked_again_after_its_enable(tmp_path):
    state, calls, _ = _run_loop(tmp_path, units=[MASKED], masked=[MASKED])
    assert state == {MASKED: True}
    assert calls == [f"unmask --runtime {MASKED}", f"enable {MASKED}",
                     f"mask --runtime {MASKED}"]


def test_a_masked_unit_stays_masked_even_with_a_marker(tmp_path):
    state, calls, _ = _run_loop(tmp_path, units=[MASKED], masked=[MASKED],
                                markers=[MASKED])
    assert state == {MASKED: True}
    assert calls[-1] == f"mask --runtime {MASKED}"


def test_a_unit_this_boots_pass_granted_is_not_masked_again(tmp_path):
    state, calls, out = _run_loop(tmp_path, units=[MASKED, GRANTED, FRESH],
                                  masked=[MASKED], markers=[GRANTED])
    assert state == {MASKED: True, GRANTED: False, FRESH: True}
    assert [call for call in calls if call.endswith(GRANTED)] == [f"enable {GRANTED}"]
    assert not any(call.startswith(("start", "stop", "restart", "unmask --runtime " + GRANTED))
                   for call in calls)
    assert GRANTED in out and "changed" not in out


def test_a_fresh_unit_without_mask_or_marker_is_masked(tmp_path):
    state, calls, out = _run_loop(tmp_path, units=[FRESH])
    assert state == {FRESH: True}
    assert calls == [f"enable {FRESH}", f"mask --runtime {FRESH}"]
    assert out == ""


def test_a_marker_without_this_boots_summary_is_no_grant(tmp_path):
    state, _, _ = _run_loop(tmp_path, units=[GRANTED], markers=[GRANTED],
                            summary_boot="ffffffff-ffff-ffff-ffff-ffffffffffff")
    assert state == {GRANTED: True}
    state, _, _ = _run_loop(tmp_path / "none", units=[GRANTED], markers=[GRANTED],
                            summary_boot=None)
    assert state == {GRANTED: True}


def test_a_marker_that_is_not_what_a_pass_writes_is_no_grant(tmp_path):
    granted = tmp_path / "run" / "azazel-activation" / "granted"
    granted.mkdir(parents=True)
    (granted / GRANTED).write_text("x")
    state, _, _ = _run_loop(tmp_path, units=[GRANTED])
    assert state == {GRANTED: True}
    other = tmp_path / "linked"
    granted = other / "run" / "azazel-activation" / "granted"
    granted.mkdir(parents=True)
    (other / "target").write_bytes(b"")
    (granted / GRANTED).symlink_to(other / "target")
    state, _, _ = _run_loop(other, units=[GRANTED])
    assert state == {GRANTED: True}


def test_a_granted_unit_whose_file_changed_is_kept_and_named(tmp_path):
    state, _, out = _run_loop(tmp_path, units=[GRANTED], markers=[GRANTED],
                              changed=[GRANTED])
    assert state == {GRANTED: False}
    assert "unit files changed" in out and GRANTED in out.split("changed", 1)[1]


def test_the_installer_writes_the_note_the_controller_reads():
    script = _installer()
    assert "/" + INSTALL_UNMASK_NOTE in script
    assert '"schema":"' + INSTALL_UNMASK_SCHEMA + '"' in script
    assert script.index('rm -f "$link"') < script.index('systemctl enable "$unit"')
