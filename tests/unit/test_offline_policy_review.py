"""Synthetic F4 fixtures. Simulate uid/gid only; never chown or install."""
import os
from pathlib import Path

import pytest

DATA = b'prepared_ports: {}\n'


@pytest.fixture
def image(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / 'tools/r3-backup'))
    import offline_policy_review as guard
    root = tmp_path.resolve() / 'image'
    policy = root / 'etc/azazel/decoy' / guard.NAME
    policy.parent.mkdir(parents=True)
    for path in (root, root / 'etc', root / 'etc/azazel', policy.parent):
        path.chmod(0o755)
    ownership = {}
    original = guard._metadata

    def synthetic(path):
        return (*ownership.get(path, (0, 0)), *original(path)[2:])

    monkeypatch.setattr(guard, '_metadata', synthetic)
    return guard, root, policy, ownership


def check(guard, root):
    return guard.review_image(root, DATA, operation='offline-upgrade')


def put(policy, data=DATA):
    policy.write_bytes(data)
    policy.chmod(0o644)


def test_pending_not_authorized(image):
    guard, root, policy, _ = image
    put(policy)
    before = policy.stat()
    assert check(guard, root) == 'synthetic_match_pending_approval'
    assert policy.stat().st_ino == before.st_ino
    assert policy.stat().st_mtime_ns == before.st_mtime_ns
    assert policy.read_bytes() == DATA
    assert guard.review_image(root, DATA) == 'operation_unresolved'
    assert guard.review_image(root, DATA, operation='fresh') == 'operation_unresolved'


@pytest.mark.parametrize('level', [0, 1, 2, 3, 4])
@pytest.mark.parametrize('drift', ['owner', 'group', 'mode'])
def test_every_component(image, level, drift):
    guard, root, policy, ownership = image
    put(policy)
    target = (policy, *policy.parents[:4])[level]
    if drift == 'mode':
        target.chmod(0o664 if level == 0 else 0o700)
    else:
        ownership[target] = (1, 0) if drift == 'owner' else (0, 1)
    assert check(guard, root) == ('directory_mismatch' if level else 'file_mismatch')
    assert policy.read_bytes() == DATA


@pytest.mark.parametrize('kind', ['symlink', 'hardlink', 'fifo', 'directory'])
def test_file_type(image, kind):
    guard, root, policy, _ = image
    other = root / 'other'
    put(other)
    if kind == 'symlink':
        policy.symlink_to(other)
    elif kind == 'hardlink':
        os.link(other, policy)
    elif kind == 'fifo':
        os.mkfifo(policy)
    else:
        policy.mkdir()
    assert check(guard, root) == 'file_mismatch'


@pytest.mark.parametrize('extra', [None, '.hidden', 'policy.bak'])
def test_closed_directory(image, extra):
    guard, root, policy, _ = image
    if extra:
        put(policy)
        (policy.parent / extra).touch()
    assert check(guard, root) == 'missing_or_residual'
    assert policy.exists() == bool(extra)


def test_paths(image):
    guard, root, policy, _ = image
    put(policy)
    alias = root.parent / 'alias'
    alias.symlink_to(root)
    for path in (Path('/'), Path('relative'), alias):
        assert check(guard, path) == 'invalid_image'
    other = root.parent / 'other'
    other.mkdir(mode=0o755)
    (other / 'etc').symlink_to(root / 'etc')
    assert check(guard, other) == 'directory_mismatch'


def test_io_error(image, monkeypatch):
    guard, root, policy, _ = image
    put(policy)
    def denied(path):
        raise PermissionError('synthetic-private-marker')
    monkeypatch.setattr(guard, '_metadata', denied)
    assert check(guard, root) == 'inspection_incomplete'


@pytest.mark.parametrize('data', [DATA + b'\n', b'', b' ', b'X' * 1048577])
def test_bytes_preserved(image, data):
    guard, root, policy, _ = image
    put(policy, data)
    assert check(guard, root) == ('policy_mismatch' if data == DATA + b'\n' else 'missing_or_invalid_copy')
    assert policy.read_bytes() == data
