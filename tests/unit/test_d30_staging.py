import pytest

from test_redirect_policy_guard import check


@pytest.mark.parametrize('kind', ['clean', 'extra', 'hidden', 'link', 'writable', 'old', 'implicit', 'upgrade'])
def test_fresh_skeleton(tmp_path, kind):
    root = tmp_path.resolve() / 'dest'
    root.mkdir(mode=0o700)
    (root / 'etc').mkdir(mode=0o755)
    (root / 'usr').mkdir(mode=0o755)
    leaf = root / 'usr/lib'
    leaf.mkdir(mode=0o755)
    args = [] if kind == 'implicit' else ['--fresh-skeleton']
    if kind == 'extra':
        (root / 'var').mkdir()
    elif kind == 'hidden':
        (leaf / '.old').touch()
    elif kind == 'link':
        leaf.rename(root.parent / 'outside')
        leaf.symlink_to(root.parent / 'outside')
    elif kind == 'writable':
        leaf.chmod(0o777)
    elif kind == 'old':
        (root / 'etc/azazel').mkdir()
    elif kind == 'upgrade':
        args.append('--offline-upgrade')
    before = {p: p.lstat() for p in root.rglob('*')}
    result = check(root, *args)
    if kind == 'clean':
        assert result.returncode == 1 and b'interpreter was not found' in result.stderr
    else:
        assert result.returncode == 2 and b'redirect policy check failed' in result.stderr
    assert before.keys() == set(root.rglob('*'))
    for path, prev in before.items():
        assert path.lstat().st_ino == prev.st_ino and path.lstat().st_mtime_ns == prev.st_mtime_ns
