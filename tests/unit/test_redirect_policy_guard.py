"""Only disposable DESTDIRs. Never invoke host setup or service management."""
import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "packaging/install.sh"
SOURCE = ROOT / "packaging/decoy/edge-redirect-policy.yaml"


def check(root, *args):
    return subprocess.run(
        ["/bin/sh", str(SCRIPT), "--without-service-manager", "--without-accounts", *args],
        env={"PATH": "/usr/bin:/bin", "DESTDIR": str(root), "PYTHON": "/nonexistent"},
        capture_output=True, timeout=10, check=False,
    )


def test_exact_match_only_is_read_only(tmp_path):
    policy = tmp_path / "etc/azazel/decoy/edge-redirect-policy.yaml"
    policy.parent.mkdir(parents=True)
    flag = "--check-redirect-policy-only"
    assert check(tmp_path, flag).returncode == 2
    policy.write_bytes(SOURCE.read_bytes())
    before = policy.stat()
    result = check(tmp_path, flag)
    assert result.returncode == 0
    assert result.stdout == b"redirect policy bytes match\n"
    assert policy.stat().st_ino == before.st_ino
    assert policy.stat().st_mtime_ns == before.st_mtime_ns
    assert list(tmp_path.iterdir()) == [tmp_path / "etc"]


@pytest.mark.parametrize("kind", ["content", "newline", "empty", "directory", "fifo",
                                  "link", "dangling", "parent_link"])
def test_refusal_precedes_installation(tmp_path, kind):
    root = tmp_path / "root"
    policy = root / "etc/azazel/decoy/edge-redirect-policy.yaml"
    policy.parent.mkdir(parents=True)
    valid = tmp_path / "valid"
    valid.write_bytes(SOURCE.read_bytes())
    if kind == "directory":
        policy.mkdir()
    elif kind == "fifo":
        os.mkfifo(policy)
    elif kind in ("link", "dangling"):
        policy.symlink_to(valid if kind == "link" else tmp_path / "missing")
    elif kind == "parent_link":
        policy.parent.rmdir()
        policy.parent.symlink_to(tmp_path)
        (tmp_path / policy.name).write_bytes(valid.read_bytes())
    else:
        policy.write_bytes({"newline": valid.read_bytes() + b"\n", "empty": b"",
                            "content": b"synthetic-private-marker"}[kind])
    for flag in ("--check-redirect-policy-only", "--gateway"):
        result = check(root, flag)
        assert result.returncode == 2
        assert b"redirect policy check failed" in result.stderr
        assert b"synthetic-private-marker" not in result.stderr + result.stdout
        assert list(root.iterdir()) == [root / "etc"]
