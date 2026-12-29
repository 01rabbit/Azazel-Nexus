"""F4 rehearsal only. Trusted, quiescent synthetic tree; no installer or CLI.

C21 ownership, modes and closed directory contents are hypotheses, not an
approved baseline. Even a match conveys neither offline proof nor permission.
"""
import os
from pathlib import Path
import stat

from upgrade_review import POLICY_LIMIT, policy_gate

NAME = 'edge-redirect-policy.yaml'


def _metadata(path):
    s = path.lstat()
    return s.st_uid, s.st_gid, s.st_mode, s.st_nlink


def review_image(root, packaged, *, operation=None):
    if operation != 'offline-upgrade':
        return 'operation_unresolved'
    try:
        if not isinstance(root, Path) or not root.is_absolute() or root == root.parent:
            return 'invalid_image'
        if root.resolve(strict=True) != root:
            return 'invalid_image'
        directory = root
        for component in ('', 'etc', 'azazel', 'decoy'):
            directory = directory / component
            if _metadata(directory)[:3] != (0, 0, stat.S_IFDIR | 0o755):
                return 'directory_mismatch'
        if os.listdir(directory) != [NAME]:
            return 'missing_or_residual'
        policy = directory / NAME
        if _metadata(policy) != (0, 0, stat.S_IFREG | 0o644, 1):
            return 'file_mismatch'
        with policy.open('rb') as stream:
            installed = stream.read(POLICY_LIMIT + 1)
    except (OSError, ValueError, RuntimeError):
        return 'inspection_incomplete'
    result = policy_gate(installed, packaged, attributes_match=True)
    return 'synthetic_match_pending_approval' if result == 'matched' else result
