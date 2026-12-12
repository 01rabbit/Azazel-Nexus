"""`tools/firmware_update_check.py`: the installer's firmware warning.

Warn-only: a TPM-bound commissioning volume and an fwupd update waiting for a
reboot (the pilot incident of 2026-12-12). The tool never changes anything.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

import pytest

TOOL = Path(__file__).resolve().parents[2] / "tools" / "firmware_update_check.py"
_spec = importlib.util.spec_from_file_location("_firmware_update_check", TOOL)
fw = importlib.util.module_from_spec(_spec)
sys.modules["_firmware_update_check"] = fw
_spec.loader.exec_module(fw)

TPM_LINE = ("azn-commissioning UUID=<commissioning-LUKS-UUID> none "
            "luks,tpm2-device=auto,headless=yes,password-cache=no,nofail,token-timeout=20s\n")
PASS_LINE = "azn-commissioning UUID=<commissioning-LUKS-UUID> none luks,nofail\n"


def _root(tmp_path, crypttab):
    (tmp_path / "etc").mkdir(parents=True, exist_ok=True)
    if crypttab is not None:
        (tmp_path / "etc" / "crypttab").write_text(crypttab, encoding="utf-8")
    return tmp_path


def test_tpm_bound_reads_the_options_field():
    assert fw.tpm_bound(TPM_LINE)
    assert not fw.tpm_bound(PASS_LINE)
    assert not fw.tpm_bound("#" + TPM_LINE)
    assert not fw.tpm_bound("tpm2-device=auto\n")


@pytest.mark.parametrize("history,count", [
    ({"Devices": [{"Name": "UEFI CA", "UpdateState": "needs-reboot"}]}, 1),
    ({"Devices": [{"Name": "UEFI CA", "UpdateState": 4}]}, 1),
    ({"Devices": [{"Name": "UEFI CA", "Flags": ["internal", "needs-reboot"]}]}, 1),
    ({"Devices": [{"Name": "UEFI CA", "UpdateState": "success"}]}, 0),
    ({"Devices": [{"Name": "x", "UpdateState": True}]}, 0),
    ({"Devices": []}, 0),
])
def test_needs_reboot(history, count):
    assert fw.needs_reboot(history) == count


def test_no_tpm_binding_has_nothing_to_warn(tmp_path):
    def never():
        raise AssertionError("fwupd is not asked on a node without a TPM binding")

    assert fw.check(_root(tmp_path, PASS_LINE), history=never) == (0, "not_tpm_bound")
    assert fw.check(_root(tmp_path / "none", None), history=never) == (0, "not_tpm_bound")


def test_pending_reboot_on_a_tpm_bound_node_warns(tmp_path):
    history = {"Devices": [{"Name": "UEFI CA", "UpdateState": "needs-reboot"}]}
    assert fw.check(_root(tmp_path, TPM_LINE), history=lambda: history) == (
        1, "tpm_bound fwupd_needs_reboot 1")


def test_no_pending_reboot(tmp_path):
    assert fw.check(_root(tmp_path, TPM_LINE), history=lambda: {"Devices": []}) == (
        0, "tpm_bound no_pending_reboot")


def test_unreadable_history_warns(tmp_path):
    assert fw.check(_root(tmp_path, TPM_LINE), history=lambda: None) == (
        1, "tpm_bound fwupd_history_unreadable")


def test_main_rejects_bad_arguments(capsys):
    assert fw.main([]) == 2
    assert fw.main(["apply"]) == 2


def test_the_installer_only_warns():
    text = (TOOL.parents[1] / "packaging" / "install.sh").read_text(encoding="utf-8")
    start = text.index("firmware_update_check.py")
    block = text[start:text.index("\nfi\n", start)]
    assert "exit" not in block
