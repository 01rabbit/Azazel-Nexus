"""Sanitized status of retained commissioning inputs, without opening them."""

import os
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
