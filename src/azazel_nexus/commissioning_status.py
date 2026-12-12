"""Sanitized status of retained commissioning inputs, without opening them."""

import os
from pathlib import Path
import stat

from .commissioning_draft import _PROPOSAL_FILES
from .hil_preflight import COMMISSIONING_DIR, luks_backed

RECORD_REASONS = {
    "absent": "no_commissioning_record",
    "inaccessible": "commissioning_storage_inaccessible",
    "legacy": "legacy_commissioning_unverified",
    "not_read": "commissioning_not_read",
    "unverified": "signed_commissioning_unverified",
    "verified_observation": "observation_commissioning_verified",
}
_OPEN_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _visible_at(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _protected_mount(directory) -> bool:
    info = os.fstat(directory)
    return (info.st_uid == 0 and not stat.S_IMODE(info.st_mode) & 0o027
            and info.st_dev != os.stat("..", dir_fd=directory).st_dev
            and luks_backed(COMMISSIONING_DIR, stat=lambda _: info))


def retained_inputs_status() -> str:
    """Classify metadata in the protected mount. Read no record contents."""
    try:
        directory = os.open(COMMISSIONING_DIR, _OPEN_DIRECTORY)
        try:
            if not _protected_mount(directory):
                return "inaccessible"
            if any(_visible_at(directory, name) for name in _PROPOSAL_FILES):
                return "unverified"
            if _visible_at(directory, "commissioning.json"):
                return "legacy"
            return "absent"
        finally:
            os.close(directory)
    except OSError:
        return "inaccessible"


#: The operator's hint when the commissioning volume is not open (shown in
#: status and the UI as a next action). Fixed text: no device, path or number.
LOCKED_VOLUME_HINT = (
    "コミッショニングの暗号化領域が開いていません。ファームウェアや Secure Boot の"
    "更新のあとなら、TPM の測定値が変わった可能性があります。管理者がローカルの"
    "コンソールでパスフレーズを入力し、TPM を結び付け直してください"
    "（運用手順書「Firmware and Secure Boot updates on a TPM-bound node」）。"
)
_FSTAB_LIMIT = 65536


def _fstab_names_mount(root: Path) -> bool:
    try:
        with open(root / "etc" / "fstab", "rb") as handle:
            raw = handle.read(_FSTAB_LIMIT + 1)
    except OSError:
        return False
    if len(raw) > _FSTAB_LIMIT:
        return False
    target = str(COMMISSIONING_DIR)
    for line in raw.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if len(fields) >= 2 and not fields[0].startswith("#") and fields[1] == target:
            return True
    return False


def commissioning_volume_locked(root: Path = Path("/")) -> bool:
    """True when fstab names the commissioning mount and nothing is mounted there.

    A display hint only (the pilot incident of 2026-12-12): after a
    Secure Boot or firmware update changes PCR 7, the TPM refuses to unseal
    the volume, the mount fails and the bare mount point on the root
    filesystem is left. That is what is checked: the directory is on the
    same device as its parent. Metadata only (`/etc/fstab` and two `stat`
    calls), readable by any account; nothing is opened inside the volume.
    Any doubt -- no fstab line, an unreadable path -- answers False, so the
    hint is never shown on a guess. It feeds no decision.
    """
    root = Path(root)
    if not _fstab_names_mount(root):
        return False
    path = root / str(COMMISSIONING_DIR).lstrip("/")
    try:
        here = os.stat(path, follow_symlinks=False)
        parent = os.stat(path.parent, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISDIR(here.st_mode) and here.st_dev == parent.st_dev
