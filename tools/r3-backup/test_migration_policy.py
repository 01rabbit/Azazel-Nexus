import os

import pytest

import migration_policy as policy
from azazel_nexus.edge_issuer import EdgeFloor, encode_floor
from azazel_r3_backup_review import Blocked


def test_prepare_resume_and_reject_drift(tmp_path, monkeypatch):
    old = tmp_path / "capture"
    old.write_bytes(b"synthetic legacy policy")
    old.chmod(0o644)
    stage = tmp_path / "stage"
    stage.mkdir(mode=0o700)
    floor = encode_floor(EdgeFloor("0.2.3", policy.OLD))
    checked = policy.read_policy

    def fixture_owner(path, uid, gid, mode, digest, **options):
        if path == old:
            assert (uid, gid, mode, digest) == (0, 0, 0o644, policy.LEGACY)
            digest = policy.hashlib.sha256(b"synthetic legacy policy").hexdigest()
            uid, gid = os.geteuid(), os.getegid()
        return checked(path, uid, gid, mode, digest, **options)

    monkeypatch.setattr(policy, "read_policy", fixture_owner)
    with pytest.raises(Blocked):
        policy.prepare(stage, old, encode_floor(EdgeFloor("0.2.4", policy.OLD)))
    assert list(stage.iterdir()) == []
    with monkeypatch.context() as paused:
        def interrupted(*args, **kwargs):
            raise InterruptedError

        paused.setattr(os, "link", interrupted)
        with pytest.raises(InterruptedError):
            policy.prepare(stage, old, floor)
    assert list(stage.iterdir()) == []
    policy.prepare(stage, old, floor)
    output = stage / policy.OUTPUT
    inode = output.stat().st_ino
    policy.prepare(stage, old, floor)
    assert output.stat().st_ino == inode
    assert output.read_bytes() == policy.SOURCE.read_bytes()
    for path in (old, output):
        path.chmod(0o666)
        with pytest.raises(Blocked):
            policy.prepare(stage, old, floor)
        path.chmod(0o644 if path == old else 0o600)
    output.write_bytes(b"corrupt")
    with pytest.raises(Blocked):
        policy.prepare(stage, old, floor)
    assert output.read_bytes() == b"corrupt"
    assert old.read_bytes() == b"synthetic legacy policy"
