"""Authenticate the capture supervisor's current gateway epoch."""

from __future__ import annotations

import fcntl
import os
from pathlib import Path
import pwd
import re
import stat

from azazel_nexus.observation_status import is_acquisition_epoch, record_lock_owner

PROOF_PATH = Path("/run/azazel-gateway-source-proof/started")
_OPEN = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
_MATCH = re.compile(rb"([1-9][0-9]{0,9}) ([0-9a-f-]{36})\n")


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns


def _check_proof(path: Path, epoch: str, *, uid: int, gid: int, run_owner: int) -> bool:
    run = os.open(path.parent.parent, _OPEN | os.O_DIRECTORY)
    try:
        info = os.fstat(run)
        if info.st_uid != run_owner or info.st_mode & 0o022:
            return False
        directory = os.open(path.parent.name, _OPEN | os.O_DIRECTORY, dir_fd=run)
        try:
            info = os.fstat(directory)
            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, 0o2755):
                return False
            fd = os.open(path.name, _OPEN | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, "rb") as stream:
                source = os.fstat(fd)
                if (source.st_mode != (stat.S_IFREG | 0o644) or source.st_nlink != 1
                        or (source.st_uid, source.st_gid) != (uid, gid)):
                    return False
                match = _MATCH.fullmatch(stream.read(64))
                if match is None or match[2] != epoch.encode("ascii"):
                    return False
                pid = int(match[1])
                # An unprivileged reader with only read access cannot acquire
                # the opposing write lock. Reject pathname replacement races.
                return (record_lock_owner(fd, 0) == (fcntl.F_WRLCK, pid)
                        and _stamp(source) == _stamp(os.stat(
                            path.name, dir_fd=directory, follow_symlinks=False)))
        finally:
            os.close(directory)
    finally:
        os.close(run)


def gateway_source_is_live(epoch: str) -> bool:
    """Require the actual source supervisor's live proof for this epoch."""
    if not is_acquisition_epoch(epoch):
        return False
    try:
        account = pwd.getpwnam("azgatewaycapture")
        return account.pw_uid != 0 and _check_proof(
            PROOF_PATH, epoch, uid=account.pw_uid, gid=account.pw_gid, run_owner=0
        )
    except (OSError, KeyError, ValueError):
        return False
