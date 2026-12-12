"""`commissioning_volume_locked`: the display hint after a TPM unseal failure.

The pilot incident of 2026-12-12: a Secure Boot signature database update
changed PCR 7, the TPM refused to unseal the commissioning volume, and the
mount point stayed bare on the root filesystem. The hint must appear then,
and never on a guess.
"""

from __future__ import annotations

import os
from pathlib import Path

from azazel_nexus import commissioning_status as cs

LINE = ("/dev/mapper/azn-commissioning /etc/azazel/commissioning ext4 "
        "nodev,nosuid,noexec,nofail,x-systemd.device-timeout=300s 0 0\n")


def _root(tmp_path: Path, fstab: str | None, *, mount_point: bool = True) -> Path:
    root = tmp_path / "root"
    (root / "etc" / "azazel").mkdir(parents=True)
    if mount_point:
        (root / "etc" / "azazel" / "commissioning").mkdir()
    if fstab is not None:
        (root / "etc" / "fstab").write_text(fstab, encoding="utf-8")
    return root


def test_bare_mount_point_with_an_fstab_line_is_locked(tmp_path):
    assert cs.commissioning_volume_locked(_root(tmp_path, LINE)) is True


def test_no_fstab_line_says_nothing(tmp_path):
    assert cs.commissioning_volume_locked(_root(tmp_path, "# nothing\n")) is False
    assert cs.commissioning_volume_locked(_root(tmp_path / "b", None)) is False


def test_commented_line_does_not_count(tmp_path):
    assert cs.commissioning_volume_locked(_root(tmp_path, "#" + LINE)) is False


def test_missing_mount_point_says_nothing(tmp_path):
    assert cs.commissioning_volume_locked(_root(tmp_path, LINE, mount_point=False)) is False


def test_a_mounted_volume_is_not_locked(tmp_path, monkeypatch):
    root = _root(tmp_path, LINE)
    real = os.stat

    def stat(path, *args, **kwargs):
        info = real(path, *args, **kwargs)
        if Path(path).name == "commissioning":
            return os.stat_result((info.st_mode, info.st_ino, info.st_dev + 1, *tuple(info)[3:]))
        return info

    monkeypatch.setattr(cs.os, "stat", stat)
    assert cs.commissioning_volume_locked(root) is False


def test_an_oversized_fstab_says_nothing(tmp_path):
    root = _root(tmp_path, LINE + "#" * (cs._FSTAB_LIMIT + 1))
    assert cs.commissioning_volume_locked(root) is False


def test_the_hint_names_no_path():
    from azazel_nexus.status_view import _PATHISH

    assert not _PATHISH.search(cs.LOCKED_VOLUME_HINT)
