"""Linux multi-root rehearsal. Fixed logical names under fresh synthetic trees only."""
import os
import re
import stat
from pathlib import Path, PurePosixPath

import azazel_r3_backup_review as r
from azazel_r3_backup_review import require

VENV = "opt/azazel-nexus/venv"
SYSTEM = "etc/systemd/system"
CONFIG = "etc/azazel"
STATE = "var/lib/azazel"
LURE = "var/lib/private/azazel/lure"
EDGE = "opt/azazel/edge-core"
GUARD = "etc/azazel-os-guard"
HOLD = "etc/sysusers.d/azazel-os-hold.conf"
REQUIRED_R = (EDGE + "/bin/azazel-edge-core", EDGE + "/config/redirect_policy.yaml",
              *(EDGE + "/azazel-edge-core-0.2.3-x86_64" + suffix
                for suffix in (".manifest.json", ".manifest.json.sig", ".tar.gz")),
              GUARD + "/guard_watch.py", GUARD + "/static.nft", GUARD + "/hold.nft", HOLD)
ROOTS = {
    "R": (EDGE, GUARD, "etc/sysusers.d", VENV, SYSTEM, "usr/lib/systemd/system", "usr/libexec/azazel",
          "usr/share/azazel", "etc/hostapd", "etc/azazel-edge",
          "etc/NetworkManager/system-connections", "etc/systemd/network",
          "etc/nftables.d", "usr/lib/systemd/system-preset",
          "usr/share/polkit-1/rules.d", "usr/lib/tmpfiles.d"),
    "S": (CONFIG, STATE, LURE),
}
PROTECTED = (CONFIG + "/commissioning", STATE + "/secrets")
# Invented names, never insert observations from a live machine here.
SOCKETS = tuple(STATE + "/ipc/s%02d" % i for i in range(8))


def approved(role):
    if role == "S":
        return {STATE + "/lure": "../private/azazel/lure"}
    require(role == "R", "role")
    result = {VENV + "/bin/python": "/usr/bin/python3"}
    for i in range(3):
        result[VENV + "/bin/alias%d" % i] = "python"
        result[SYSTEM + "/fixture-mask%d.service" % i] = "/dev/null"
    for i in range(25):
        name = "fixture-%02d.service" % i
        result[SYSTEM + "/example.target.wants/" + name] = "/usr/lib/systemd/system/" + name
    return result


def parse_mountinfo(lines):
    """Keep mount IDs: bind mounts can have the same major:minor as their parent."""
    result = {}
    for raw in lines:
        fields = raw.rstrip("\n").split()
        require(len(fields) >= 10 and "-" in fields[6:-3] and fields[0].isdigit()
                and fields[1].isdigit() and re.fullmatch(r"\d+:\d+", fields[2]),
                "mountinfo")
        def decode(match):
            return chr(int(match[1], 8))
        value = fields[4]
        require(not re.search(r"\\(?!040|011|012|134)", value), "mount escape")
        path = PurePosixPath(re.sub(r"\\(040|011|012|134)", decode, value))
        require(path.anchor == "/" and ".." not in path.parts, "mount path")
        result.setdefault(path, []).append((fields[0], fields[2], fields[3]))
    require(PurePosixPath("/") in result, "mount table")
    return result


def read_mounts():
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as src:
        return parse_mountinfo(src)


def boundaries(table, root, excluded=()):
    root = PurePosixPath(root)
    require(root.anchor == "/" and ".." not in root.parts, "boundary root")
    allowed = {root / name for name in excluded}
    found = []
    for point, mounts in table.items():
        if point == root or root in point.parents:
            require(point in allowed and len(mounts) == 1, "unexpected mount")
            found.append((str(point.relative_to(root)), mounts[0]))
    return tuple(sorted(found))


class MultiRootPair(r.StreamPair):
    """One private directory tree per role. Never accepts host source paths."""

    def __init__(self, *, target_commit=None):
        super().__init__(runtime_root="/mock/runtime", state_root="/mock/state",
                         target_commit=target_commit)
        for role, box in self._sets():
            box.source = box.root / "layout"
            box.source.mkdir(mode=0o700)
            for key in ROOTS[role]:
                (box.source / key).mkdir(parents=True, exist_ok=True)
        self.state.exclusions = tuple(sorted(PROTECTED + SOCKETS))
        self._baseline = None

    def _links(self, role):
        return approved(role)

    def _runtime_exclusions(self):
        return ()

    def _omit(self, path, key):
        return False

    def _finish_selection(self, omissions):
        require(not omissions, "unexpected exclusion")

    def _context(self):
        require(self.roots == {"R": "/mock/runtime", "S": "/mock/state"}
                and self.runtime.exclusions == self._runtime_exclusions()
                and self.state.exclusions == tuple(sorted(PROTECTED + SOCKETS)), "scope drift")
        return dict(profile="multi-root-fixture-v1", target=self.target_commit,
                    roots={k: list(v) for k, v in ROOTS.items()},
                    protected=list(PROTECTED), sockets=list(SOCKETS),
                    links={role: self._links(role) for role in ROOTS})

    def _mounts(self):
        table = read_mounts()
        # Reject changed mounts anywhere in the private workspace, even on the
        # same device. Only the two exact protected S boundaries may be mounts.
        boundaries(table, self.runtime.root)
        return boundaries(table, self.state.root,
                          tuple("layout/" + key for key in PROTECTED))

    def _inspect_layout(self, role, box):
        roots = tuple(map(PurePosixPath, ROOTS[role]))
        parents = {part for key in roots for part in key.parents}
        links = self._links(role)
        omissions = []
        seen, sockets, found_links = set(), set(), set()

        def visit(path):
            key = path.relative_to(box.source)
            name = str(key)
            require(len(key.parts) <= r.MAX_DEPTH, "depth")
            require(key in parents or any(key.is_relative_to(item) for item in roots),
                    "outside selected roots")
            if role == "R" and self._omit(path, key):
                omissions.append(name)
                return
            if role == "S" and name in PROTECTED:
                # No enumeration of excluded directories.
                require(stat.S_ISDIR(path.lstat().st_mode), "protected type")
                return
            mode = path.lstat().st_mode
            if key in parents or key in roots:
                require(stat.S_ISDIR(mode), "root type")
                if key in roots:
                    seen.add(key)
            if name in links:
                require(stat.S_ISLNK(mode), "expected symlink")
                found_links.add(name)
            if role == "S" and name in SOCKETS:
                require(stat.S_ISSOCK(mode), "socket type")
                sockets.add(name)
                return
            if stat.S_ISDIR(mode):
                with os.scandir(path) as entries:
                    for entry in entries:
                        visit(Path(entry.path))
            elif stat.S_ISLNK(mode):
                require(links.get(name) == os.readlink(path), "unapproved symlink")
            else:
                require(stat.S_ISREG(mode), "unknown special file")

        visit(box.source)
        require(seen == set(roots), "missing root")
        if role == "R":
            for item in REQUIRED_R:
                path = box.source / item
                require(path.is_file() and path.stat().st_size > 0, "incomplete runtime")
            self._finish_selection(omissions)
        require(found_links == set(links), "missing symlink")
        if role == "S":
            require(sockets == set(SOCKETS), "socket evidence")

    def _guard(self):
        current = self._mounts()
        if self._baseline is None:
            self._baseline = current
        require(self._baseline == current, "mount drift")
        for role, box in self._sets():
            self._inspect_layout(role, box)
        require(self._mounts() == current, "mount drift")

    def preflight(self, *, budget):
        result = super().preflight(budget=budget)
        result["excluded_sockets"] = list(SOCKETS)
        result["protected_mounts"] = [row[0] for row in self._baseline]
        return result

    def verify(self, manifest, trusted):
        self._mounts()
        super().verify(manifest, trusted)

    def resume(self, trusted):
        self._mounts()
        return super().resume(trusted)

    def restore_runtime(self, manifest, trusted, *, timeout=300):
        self._mounts()
        return super().restore_runtime(manifest, trusted, timeout=timeout)
