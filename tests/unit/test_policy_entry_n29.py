"""Exercise only preflight: no manager/accounts, deliberately absent runtime."""
from test_redirect_policy_guard import check, SOURCE
import pytest


@pytest.mark.parametrize('kind', ['missing', 'exact', 'hidden', 'state', 'legacy'])
def test_implicit_upgrade_stops(tmp_path, kind):
    root = tmp_path.resolve()
    policy = root / 'etc/azazel/decoy' / SOURCE.name
    if kind == 'hidden':
        (root / '.residue').touch()
    elif kind == 'state':
        (root / 'var/lib/azazel').mkdir(parents=True)
    else:
        policy.parent.mkdir(parents=True)
        if kind != 'missing':
            policy.write_bytes(SOURCE.read_bytes() if kind == 'exact' else b'legacy')
    before = [(p, p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None) for p in root.rglob('*')]
    result = check(root, '--gateway')
    assert result.returncode == 2 and b'redirect policy check failed' in result.stderr
    assert before == [(p, p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None) for p in root.rglob('*')]


@pytest.mark.parametrize('present', [False, True])
def test_clean_staging_reaches_runtime_check(tmp_path, present):
    root = tmp_path.resolve() / 'clean'
    if present:
        root.mkdir()
    result = check(root, '--gateway')
    assert result.returncode == 1 and b'interpreter was not found' in result.stderr
    assert root.exists() == present and (not present or not list(root.iterdir()))


def test_upgrade_not_authorized_by_bytes(tmp_path):
    root = tmp_path.resolve()
    policy = root / 'etc/azazel/decoy' / SOURCE.name
    policy.parent.mkdir(parents=True)
    policy.write_bytes(SOURCE.read_bytes())
    before = policy.stat()
    result = check(root, '--offline-upgrade')
    assert result.returncode == 2 and b'upgrade review:' in result.stderr
    assert policy.stat().st_ino == before.st_ino and policy.read_bytes() == SOURCE.read_bytes()
    assert check(root, '--offline-upgrade', '--check-redirect-policy-only').returncode == 2
