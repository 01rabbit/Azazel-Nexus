"""Synthetic #649 systemd selection. No systemd calls or host paths."""
import os
import stat
from contextlib import contextmanager
from pathlib import PurePosixPath

from azazel_r3_backup_review import require
from multi_root import SYSTEM, approved
from procedure_pair import ProcedurePair

VENDOR = "usr/lib/systemd/system"
WANTS = SYSTEM + "/example.target.wants"


def _links():
    # Fixed fixture names and exact destinations. No wildcards in link policy.
    return {key.replace("/fixture-", "/azazel-fixture-"):
            target.replace("/fixture-", "/azazel-fixture-")
            for key, target in approved("R").items()}


def _selection(key):
    """Return False for an unrelated subtree before descending into it."""
    if key.parent in (PurePosixPath(VENDOR), PurePosixPath(SYSTEM)):
        if key.name.endswith(".wants"):
            return str(key) == WANTS
        return key.name.startswith("azazel")
    if key.parent == PurePosixPath(WANTS):
        return str(key) in _links()
    return True


def _check_omitted_link(path):
    if stat.S_ISLNK(path.lstat().st_mode):
        target = PurePosixPath(os.readlink(path)).name
        require(not target.startswith("azazel"), "unapproved unit alias")


class UnitPair(ProcedurePair):
    """Project units, drop-ins, masks and exact enable links in a mock layout."""

    def __init__(self, *, target_commit=None):
        super().__init__(target_commit=target_commit)
        self._omitted = None

    def _context(self):
        return dict(super()._context(), profile="selected-systemd-v1")

    def _links(self, role):
        return _links() if role == "R" else approved(role)

    def _runtime_exclusions(self):
        return self._omitted or ()

    def _omit(self, path, key):
        if _selection(key):
            if str(key) == WANTS:
                require(stat.S_ISDIR(path.lstat().st_mode), "wants directory")
            return False
        # Inspect every omitted top-level link and every enable link. A
        # chain through these directories is caught at its final hop without
        # resolving absolute targets against the host or following a cycle.
        if key.parent in (PurePosixPath(SYSTEM), PurePosixPath(VENDOR)) and key.name.endswith(".wants"):
            require(stat.S_ISDIR(path.lstat().st_mode), "wants directory")
            for child in path.iterdir():
                require(not child.name.startswith("azazel"), "unapproved enable")
                _check_omitted_link(child)
        else:
            if key.parent == PurePosixPath(WANTS):
                require(not key.name.startswith("azazel"), "unapproved enable")
            _check_omitted_link(path)
        return True

    def _finish_selection(self, omissions):
        current = tuple(sorted(omissions))
        require(sum(len(os.fsencode(key)) + 16 for key in current) <= 65536,
                "unit selection budget")
        if self._omitted is None:
            self._omitted = current
            self.runtime.exclusions = current
        require(current == self._omitted == self.runtime.exclusions, "unit selection drift")

    @contextmanager
    def _checked(self, directory, manifest, trusted, *, resuming=False):
        with super()._checked(directory, manifest, trusted, resuming=resuming) as src:
            rows = manifest["sets"]["R"]["inventory"]
            for name in rows:
                key = PurePosixPath(name)
                require(_selection(key) and all(_selection(part) for part in key.parents),
                        "outside systemd scope")
            for name, target in self._links("R").items():
                require(rows.get(name, {}).get("target") == target, "missing approved link")
            yield src
