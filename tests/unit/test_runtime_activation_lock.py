"""The activation pass lock and the main pass's time budget.

The pass lock is taken with a bounded wait and refuses a lock file or
directory that is not exactly what the controller creates. The budget, the
lock wait included, ends well inside the controller unit's start timeout.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from azazel_nexus_runtime import activated, activation_markers
from azazel_nexus_runtime.activation_lock import (
    PassLockBusy, PassLockRefused, acquire_pass_lock,
)

from activation_fakes import FakeClock

ROOT_DIRECTORY = Path(__file__).resolve().parents[2]


@pytest.fixture
def lock_root(tmp_path, monkeypatch):
    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid())
    parent = tmp_path / "run" / "azazel-activation"
    parent.mkdir(parents=True)
    parent.chmod(0o755)
    return tmp_path


def test_the_lock_is_created_private_and_released_on_exit(lock_root):
    with acquire_pass_lock(lock_root):
        info = (lock_root / "run/azazel-activation/pass.lock").lstat()
        assert info.st_mode & 0o777 == 0o600 and info.st_nlink == 1
        with pytest.raises(PassLockBusy):
            acquire_pass_lock(lock_root)
    with acquire_pass_lock(lock_root):
        pass


def test_a_busy_lock_is_waited_for_only_within_the_bound(lock_root):
    clock = FakeClock()
    with acquire_pass_lock(lock_root):
        with pytest.raises(PassLockBusy):
            acquire_pass_lock(lock_root, wait_seconds=5.0, clock=clock, sleep=clock.sleep)
    assert 5.0 <= clock.now - 1000.0 < 5.2


def test_the_wait_ends_as_soon_as_the_holder_lets_go(lock_root):
    clock = FakeClock()
    holder = acquire_pass_lock(lock_root)
    polls = []

    def sleep(seconds):
        polls.append(seconds)
        holder.release()
        clock.sleep(seconds)

    with acquire_pass_lock(lock_root, wait_seconds=5.0, clock=clock, sleep=sleep):
        pass
    assert len(polls) == 1


@pytest.mark.parametrize("damage", ["mode", "symlink", "link-count", "directory"])
def test_a_lock_file_that_is_not_what_it_must_be_is_refused(lock_root, damage):
    lock = lock_root / "run/azazel-activation/pass.lock"
    if damage == "mode":
        lock.write_text("")
        lock.chmod(0o666)
    elif damage == "symlink":
        (lock_root / "elsewhere").write_text("")
        lock.symlink_to(lock_root / "elsewhere")
    elif damage == "link-count":
        lock.write_text("")
        lock.chmod(0o600)
        os.link(lock, lock_root / "second")
    else:
        lock.mkdir()
    with pytest.raises(PassLockRefused):
        acquire_pass_lock(lock_root)


def test_a_lock_owned_by_another_user_is_refused(lock_root, monkeypatch):
    lock = lock_root / "run/azazel-activation/pass.lock"
    lock.write_text("")
    lock.chmod(0o600)
    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid() + 1)
    from azazel_nexus import grant_marker

    monkeypatch.setattr(grant_marker, "verify_marker_directory", lambda fd, **kw: None)
    with pytest.raises(PassLockRefused):
        acquire_pass_lock(lock_root)


def test_a_missing_or_loose_directory_refuses_the_lock(tmp_path, monkeypatch):
    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid())
    with pytest.raises(PassLockRefused):
        acquire_pass_lock(tmp_path)
    parent = tmp_path / "run" / "azazel-activation"
    parent.mkdir(parents=True)
    parent.chmod(0o777)
    with pytest.raises(Exception):
        acquire_pass_lock(tmp_path)


def test_the_budget_is_below_the_start_timeout_of_the_unit():
    rendered = (ROOT_DIRECTORY / "packaging/systemd/azazel-activated.service").read_text()
    [timeout] = re.findall(r"^TimeoutStartSec=(\d+)s$", rendered, re.M)
    assert timeout == "60"
    # the lock wait is inside the budget; READY and its barrier get the rest
    assert activated.PASS_LOCK_WAIT_SECONDS < activated.MAIN_PASS_BUDGET_SECONDS
    assert activated.MAIN_PASS_BUDGET_SECONDS + 7 <= int(timeout)


