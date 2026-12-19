"""#649 non-recursive permission records in a separate disposable profile."""
import base64
import binascii
import errno
import os
import stat
from contextlib import ExitStack
from pathlib import PurePosixPath

from azazel_r3_backup_review import Blocked, require
from multi_root import MultiRootPair

# Representative logical labels only. The permission fixture is outside
# both tar sources. No absolute filesystem targets are accepted.
DIRECTORIES = ("etc/azazel", "etc/azazel/operator-trust",
               "var/lib/azazel", "var/lib/azazel/playbooks",
               "data/azazel/mission-packs", "data/azazel/mission-packs/generations")
ACLS = ("system.posix_acl_access", "system.posix_acl_default")


def _attributes(fd):
    acl = {}
    for name in ACLS:
        try:
            value = os.getxattr(fd, name)
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
        else:
            acl[name] = base64.b64encode(value).decode("ascii")
    info = os.fstat(fd)
    return dict(uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode), acl=acl)


def _read_permissions(root):
    rows = {}
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        with ExitStack() as stack:
            parent = os.open(root, flags)
            stack.callback(os.close, parent)
            for key in DIRECTORIES:
                with ExitStack() as handles:
                    fd = parent
                    for part in PurePosixPath(key).parts:
                        fd = os.open(part, flags, dir_fd=fd)
                        handles.callback(os.close, fd)
                    before = os.fstat(fd).st_ctime_ns
                    rows[key] = _attributes(fd)
                    require(before == os.fstat(fd).st_ctime_ns, "permission drift")
    except OSError as exc:
        raise Blocked("permission evidence unavailable") from exc
    return rows


def _validate(rows):
    require(isinstance(rows, dict) and set(rows) == set(DIRECTORIES), "permission paths")
    for row in rows.values():
        require(isinstance(row, dict) and set(row) == {"uid", "gid", "mode", "acl"}
                and all(type(row[k]) is int and 0 <= row[k] < 2**32 - 1 for k in ("uid", "gid"))
                and type(row["mode"]) is int and 0 <= row["mode"] <= 0o7777
                and isinstance(row["acl"], dict) and set(row["acl"]) <= set(ACLS),
                "permission fields")
        for encoded in row["acl"].values():
            require(isinstance(encoded, str) and 0 < len(encoded) <= 87384, "ACL size")
            try:
                raw = base64.b64decode(encoded, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise Blocked("ACL encoding") from exc
            require(len(raw) <= 65536 and base64.b64encode(raw).decode("ascii") == encoded,
                    "ACL encoding")


class ProcedurePair(MultiRootPair):
    """Synthetic metadata review. Never applies ownership or ACL changes."""

    def __init__(self, *, target_commit=None):
        super().__init__(target_commit=target_commit)
        self.permissions = self.runtime.root / "permissions"
        for name in DIRECTORIES:
            (self.permissions / name).mkdir(parents=True, exist_ok=True)
        self._record = None

    def _capture_context(self):
        self._mounts()
        current = _read_permissions(self.permissions)
        _validate(current)
        if self._record is None:
            self._record = current
        require(current == self._record, "permission drift")
        return dict(self._context(), runtime_permissions=current)

    def _guard(self):
        super()._guard()
        require(self._record is not None and
                _read_permissions(self.permissions) == self._record, "permission drift")

    def _verify_context(self, context):
        require(isinstance(context, dict), "permission context")
        stored = context.copy()
        _validate(stored.pop("runtime_permissions", None))
        super()._verify_context(stored)

    def observe_permissions(self):
        self._mounts()
        rows = _read_permissions(self.permissions)
        _validate(rows)
        return rows

    def review_permissions(self, bundle, *, post=None):
        """Compare only. No write-back and no inference of installer ownership."""
        self.verify(*bundle)
        saved = bundle[0]["context"]["runtime_permissions"]
        live = self.observe_permissions()
        if post is not None:
            _validate(post)
        report = {"metadata_only": [], "owner_review": []}
        for key in DIRECTORIES:
            if saved[key] != live[key]:
                category = "metadata_only" if post is not None and post[key] == live[key] else "owner_review"
                report[category].append(key)
        return report
