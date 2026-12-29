"""Offline image only. Faults model process interruption, not power loss."""
import os
from pathlib import Path
import runpy
import stat
import sys
from unittest.mock import patch

import pytest


@pytest.fixture
def image(tmp_path, monkeypatch):
    g = runpy.run_path(str(Path(__file__).resolve().parents[3] /
                           'packaging/os_guard_image.py'))['main'].__globals__
    root = tmp_path.resolve()
    monkeypatch.setattr(sys, 'argv', ['stage', str(root)])
    return g, root, root / next(iter(g['files']())), root / g['LINK']


def test_private_builder_mask(image):
    g, root, first, link = image
    old = os.umask(0o077)
    try:
        g['main']()
    finally:
        os.umask(old)
    for parent in (root / 'etc', first.parent):
        assert stat.S_IMODE(parent.stat().st_mode) == 0o755
    assert link.is_symlink()


def test_cut_after_mkdir_keeps_private_directory(image):
    g, root, first, link = image
    mkdir = Path.mkdir

    def cut(path, *args, **kwargs):
        mkdir(path, *args, **kwargs)
        if path == first.parent:
            raise InterruptedError

    old = os.umask(0o077)
    try:
        with patch.object(Path, 'mkdir', cut), pytest.raises(InterruptedError):
            g['main']()
    finally:
        os.umask(old)
    with pytest.raises(SystemExit, match='traversal'):
        g['main']()
    assert stat.S_IMODE(first.parent.stat().st_mode) == 0o700
    assert not first.exists() and not os.path.lexists(link)


@pytest.mark.parametrize('point', ['file', 'parent', 'link'])
def test_sync_fault_and_resume(image, point):
    g, root, first, link = image
    sync, fsync = g['sync_dir'], os.fsync
    events = []

    def track(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):
            events.append('file')
            if point == 'file':
                raise InterruptedError
        fsync(fd)

    def directory(path):
        if path == first.parent and first.exists():
            events.append('parent')
            if point == 'parent':
                raise InterruptedError
        if path == link.parent and link.is_symlink():
            events.append('link')
            if point == 'link':
                raise InterruptedError
        sync(path)

    with patch.dict(g, sync_dir=directory), patch.object(os, 'fsync', track), \
            pytest.raises(InterruptedError):
        g['main']()
    assert events[0] == 'file' and events[-1] == point
    assert first.exists() == (point != 'file')
    assert link.is_symlink() == (point == 'link')
    residues = list(first.parent.glob('.az-stage-*'))
    assert len(residues) == int(point == 'file')
    if residues:
        residues[0].write_bytes(b'interrupted')
    saved = {p: p.lstat().st_ino for p in [first, link, *residues] if os.path.lexists(p)}

    def resumed(path):
        sync(path)
        events.append(path)

    with patch.dict(g, sync_dir=resumed):
        g['main']()
    assert first.parent in events and events[-1] == link.parent
    assert all(p.lstat().st_ino == ino for p, ino in saved.items())
    assert all(p.read_bytes() == b'interrupted' for p in residues)
    assert first.read_bytes() == (g['HERE'] / g['files']()[first.relative_to(root)]).read_bytes()
    assert os.readlink(link) == '../' + g['UNIT']


def test_late_link_collision_preserved(image):
    g, root, first, link = image
    symlink = Path.symlink_to

    def race(path, target):
        path.write_bytes(b'foreign')
        symlink(path, target)

    with patch.object(Path, 'symlink_to', race), pytest.raises(FileExistsError):
        g['main']()
    inode = link.stat().st_ino
    with pytest.raises(SystemExit, match='activation link'):
        g['main']()
    assert link.stat().st_ino == inode and link.read_bytes() == b'foreign'


def test_corrupt_published_target_stops_before_resume(image):
    g, root, first, link = image
    publish = g['publish']

    def cut(src, dst):
        publish(src, dst)
        raise InterruptedError

    with patch.dict(g, publish=cut), pytest.raises(InterruptedError):
        g['main']()
    first.write_bytes(b'bad')
    inode = first.stat().st_ino
    with pytest.raises(SystemExit, match='installed drift'):
        g['main']()
    assert first.stat().st_ino == inode and first.read_bytes() == b'bad'
    assert not os.path.lexists(link)
