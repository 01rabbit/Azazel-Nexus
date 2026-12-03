import fcntl
import os
import subprocess
from pathlib import Path

import pytest

LOCK = Path(__file__).resolve().parents[1] / "real_process" / "suite-lock.sh"


def test_suite_lock_serializes_by_key_and_propagates_status(tmp_path):
    env = {**os.environ, "NEXUS_SUITE_LOCK_DIR": str(tmp_path)}
    command = ["bash", str(LOCK)]
    marker = tmp_path / "ran"
    lock_path = tmp_path / "shared.lock"
    with lock_path.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        waiting = subprocess.Popen(
            [*command, "shared", "touch", str(marker)], env=env
        )
        try:
            other = subprocess.run([*command, "other", "bash", "-c", "exit 19"], env=env,
                                   timeout=5, check=False)
            assert other.returncode == 19
            with pytest.raises(subprocess.TimeoutExpired):
                waiting.wait(timeout=0.2)
            assert not marker.exists()
            fcntl.flock(held, fcntl.LOCK_UN)
            assert waiting.wait(timeout=5) == 0
            assert marker.is_file()
        finally:
            if waiting.poll() is None:
                waiting.kill()
                waiting.wait()


def test_suite_lock_rejects_directory_traversal(tmp_path):
    env = {**os.environ, "NEXUS_SUITE_LOCK_DIR": str(tmp_path)}
    result = subprocess.run(["bash", str(LOCK), "../bad", "true"], env=env, timeout=5,
                            capture_output=True, check=False)
    assert result.returncode == 2
    assert list(tmp_path.iterdir()) == []


def test_suite_lock_uses_the_caller_group_permissions_in_shared_directory(tmp_path):
    env = {**os.environ, "NEXUS_SUITE_LOCK_DIR": str(tmp_path)}
    result = subprocess.run(
        ["bash", str(LOCK), "shared", "bash", "-c", "umask"],
        env=env, umask=0o007, timeout=5, capture_output=True, check=True, text=True,
    )
    assert result.stdout.strip() == "0007"
    assert (tmp_path / "shared.lock").stat().st_mode & 0o777 == 0o660
