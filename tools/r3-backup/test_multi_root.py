"""Aggregate-only fixtures. No real paths, payloads, devices or mount operations."""
import os
import shutil
import socket
import stat
import tarfile
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import azazel_r3_backup_review as r
import multi_root as m
from test_r3 import archive


BUDGET = 128 * 1024 * 1024


def ipc(path):
    path.parent.mkdir(exist_ok=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
        endpoint.bind(str(path))  # inert inode only: no listen, connect or send


def populate(pair):
    for key in m.REQUIRED_R:
        f = pair.runtime.source / key
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"x")
    for key in m.SOCKETS:
        ipc(pair.state.source / key)
    for name in m.PROTECTED:
        boundary = pair.state.source / name
        boundary.mkdir()
        os.mkfifo(boundary / "excluded")
    for role, box in pair._sets():
        for key, target in pair._links(role).items():
            path = box.source / key
            path.parent.mkdir(exist_ok=True)
            path.symlink_to(target)


def shape(pair):
    """Count virtual ancestors within totals. Match measured logical payload bytes."""
    populate(pair)
    for role, box in pair._sets():
        runtime = role == "R"
        dirs, files, size, depth = ((304, 2762, 61898771, 10) if runtime
                                    else (167, 552, 8240711, 5))
        base = box.source / (m.VENV if runtime else m.STATE)
        deep = base.joinpath(*["d"] * (depth - 1))
        deep.mkdir(parents=True)
        (deep / "leaf").touch()
        other = box.source / ("usr/share/azazel" if runtime else m.LURE)
        (other / "same").write_bytes(b"other")
        (base / "same").write_bytes(b"base")
        if runtime:
            for key, target in m.approved("R").items():
                if key.startswith(m.SYSTEM + "/example."):
                    (box.source / target.lstrip("/")).touch()
        rows = r.inventory(box.source, box.exclusions)
        for i in range(dirs - sum(stat.S_ISDIR(x["mode"]) for x in rows.values())):
            (base / ("dir%03d" % i)).mkdir()
        rows = r.inventory(box.source, box.exclusions)
        remaining = files - sum(stat.S_ISREG(x["mode"]) for x in rows.values())
        in_base = 2948 - sum(k == m.VENV or k.startswith(m.VENV + "/") for k in rows)
        payload, extra = divmod(size - 9 - (len(m.REQUIRED_R) if runtime else 0), remaining)
        for i in range(remaining):
            folder = base if not runtime or i < in_base else other
            with (folder / ("f%04d" % i)).open("wb") as dest:
                dest.write(bytes([i % 251]) * (payload + int(i < extra)))


def mountline(key, ident=2, device="8:2"):
    path = str(key).replace("\\", "\\134").replace(" ", "\\040")
    return f"{ident} 1 {device} / {path} rw - ext4 synthetic rw\n"


def table(*lines):
    return m.parse_mountinfo([mountline("/", 1), *lines])


class MountChecks(unittest.TestCase):
    def test_escaped_names(self):
        root = "/mock space"
        data = table(mountline(root + "/protected"))
        self.assertEqual(m.boundaries(data, root, ["protected"])[0][0], "protected")

    def test_same_device_and_other_device(self):
        for device in ("8:2", "253:0"):
            with self.assertRaisesRegex(r.Blocked, "mount"):
                m.boundaries(table(mountline("/mock/extra", device=device)), "/mock")

    def test_lookalike_and_nested_mounts(self):
        for key in ("/mock", "/mock/secrets-copy", "/mock/secrets/nested"):
            with self.assertRaisesRegex(r.Blocked, "mount"):
                m.boundaries(table(mountline(key)), "/mock", ["secrets"])
        self.assertEqual(m.boundaries(table(mountline("/mock2")), "/mock"), ())

    def test_stacked_or_bad_table(self):
        data = table(mountline("/mock/x"), mountline("/mock/x", 3))
        with self.assertRaisesRegex(r.Blocked, "mount"):
            m.boundaries(data, "/mock", ["x"])
        for rows in ([], ["bad"], [mountline("/no-root")]):
            with self.assertRaises(r.Blocked):
                m.parse_mountinfo(rows)

    def test_link_ancestor_even_when_approved(self):
        name = m.VENV + "/bin/python"
        data = archive((name, tarfile.SYMTYPE, "/usr/bin/python3", 0o777),
                       (name + "/child", tarfile.REGTYPE, "", 0o600))
        with self.assertRaisesRegex(r.Blocked, "ancestor"):
            r.inspect_tar(data, links=m.approved("R"))

    def test_nested_exclusion_in_tar(self):
        data = archive((m.PROTECTED[0] + "/child", tarfile.REGTYPE, "", 0o600))
        with self.assertRaisesRegex(r.Blocked, "excluded"):
            r.inspect_tar(data, m.PROTECTED)

    def test_tar_limit(self):
        self.assertEqual(r.MAX_MEMBERS, 8192)
        for n in (8191, 8192, 8193):
            data = archive(*[(str(i), tarfile.REGTYPE, "", 0o600) for i in range(n)])
            with self.subTest(n=n):
                if n == 8193:
                    with self.assertRaisesRegex(r.Blocked, "members"):
                        r.inspect_tar(data)
                else:
                    r.inspect_tar(data)


@unittest.skipUnless(shutil.which("tar", path="/usr/bin:/bin"), "requires GNU tar")
class Multi(unittest.TestCase):
    def setUp(self):
        self.p = m.MultiRootPair(target_commit="b" * 40)
        self.addCleanup(self.p.cleanup)

    def blocked(self, regex):
        with patch.object(r, "_pump") as pump, self.assertRaisesRegex(r.Blocked, regex):
            self.p.capture(budget=BUDGET)
        pump.assert_not_called()
        self.assertEqual(list(self.p.volume.iterdir()), [])

    def test_measured_shape_and_fresh_session(self):
        shape(self.p)
        plan = self.p.preflight(budget=BUDGET)
        self.assertEqual(plan["problems"], [])
        self.assertEqual(len(plan["excluded_sockets"]), 8)
        for role, n, size in (("R", 3098, 61898771), ("S", 720, 8240711)):
            self.assertEqual(plan["sets"][role]["members"], n)
            self.assertEqual(plan["sets"][role]["payload"], size)
        manifest, trusted = self.p.capture(budget=BUDGET)
        self.p.verify(manifest, trusted)
        runtime = manifest["sets"]["R"]["inventory"]
        state = manifest["sets"]["S"]["inventory"]
        self.assertEqual(sum(k == m.VENV or k.startswith(m.VENV + "/") for k in runtime), 2948)
        for rows, links in ((runtime, 32), (state, 1)):
            self.assertEqual(sum("target" in v for v in rows.values()), links)
        self.assertEqual(state[m.STATE + "/lure"]["target"], "../private/azazel/lure")
        for key in (*m.SOCKETS, *m.PROTECTED):
            self.assertNotIn(key, state)
        fresh = m.MultiRootPair(target_commit="b" * 40)
        self.addCleanup(fresh.cleanup)
        shutil.copytree(self.p.volume / "pair", fresh.volume / "pair")
        fresh.restore_runtime(*fresh.resume(trusted))
        stage = fresh.runtime.stage
        self.assertEqual(r.inventory(stage), runtime)
        self.assertFalse(fresh.state.stage.exists())
        self.assertFalse((stage / m.CONFIG).exists())
        self.assertEqual((stage / m.VENV / "same").read_bytes(), b"base")
        self.assertEqual((stage / "usr/share/azazel/same").read_bytes(), b"other")
        for key, target in m.approved("R").items():
            self.assertEqual(os.readlink(stage / key), target)
        self.assertEqual(r.inventory(self.p.state.source, self.p.state.exclusions), state)

    def test_unknown_socket(self):
        populate(self.p)
        ipc(self.p.state.source / m.STATE / "ipc/other")
        self.blocked("special")

    def test_expected_socket_replaced_by_data(self):
        populate(self.p)
        path = self.p.state.source / m.SOCKETS[0]
        path.unlink()
        path.touch()
        self.blocked("socket type")

    def test_socket_disappears(self):
        populate(self.p)
        (self.p.state.source / m.SOCKETS[-1]).unlink()
        self.blocked("socket evidence")

    def test_known_link_wrong_destination(self):
        populate(self.p)
        path = self.p.runtime.source / m.VENV / "bin/python"
        path.unlink()
        path.symlink_to("/bin/sh")
        self.blocked("symlink")

    def test_unknown_link_to_known_destination(self):
        populate(self.p)
        (self.p.runtime.source / m.SYSTEM / "unknown").symlink_to("/dev/null")
        self.blocked("symlink")

    def test_undeclared_root(self):
        populate(self.p)
        (self.p.runtime.source / "etc/azazel").mkdir()
        self.blocked("outside selected")

    def test_socket_and_protected_siblings_preserved(self):
        populate(self.p)
        keys = [m.SOCKETS[0] + "-keep", m.PROTECTED[1] + "-keep"]
        for key in keys:
            (self.p.state.source / key).touch()
        manifest, _ = self.p.capture(budget=BUDGET)
        for key in keys:
            self.assertIn(key, manifest["sets"]["S"]["inventory"])

    def test_mock_protected_mounts(self):
        populate(self.p)
        lines = [mountline(self.p.state.source / key, i + 2, "253:0")
                 for i, key in enumerate(m.PROTECTED)]
        with patch.object(m, "read_mounts", return_value=table(*lines)):
            plan = self.p.preflight(budget=BUDGET)
            self.assertEqual(len(plan["protected_mounts"]), 2)
            self.p.verify(*self.p.capture(budget=BUDGET))

    def test_unexpected_bind_before_tar(self):
        populate(self.p)
        data = table(mountline(self.p.runtime.source / m.VENV / "bin"))
        with patch.object(m, "read_mounts", return_value=data):
            self.blocked("mount")

    def test_mount_change_before_publish(self):
        populate(self.p)
        data = table(mountline(self.p.state.source / m.PROTECTED[0]))
        original = r._pump

        def mutate(*args):
            result = original(*args)
            data.clear()
            data.update(table())
            return result

        with patch.object(m, "read_mounts", return_value=data), patch.object(r, "_pump", mutate):
            with self.assertRaisesRegex(r.Blocked, "mount drift"):
                self.p.capture(budget=BUDGET)
        self.assertEqual(list(self.p.volume.iterdir()), [])

    def test_hardlink_still_blocked(self):
        populate(self.p)
        path = self.p.runtime.source / m.VENV / "file"
        path.touch()
        os.link(path, self.p.runtime.source / "usr/share/azazel/alias")
        self.blocked("hardlinks")

    def test_link_replaced_by_regular_file(self):
        populate(self.p)
        path = self.p.state.source / m.STATE / "lure"
        path.unlink()
        path.touch()
        self.blocked("expected symlink")

    def test_exact_member_limit_roundtrip(self):
        populate(self.p)
        start = self.p.preflight(budget=BUDGET)["sets"]["R"]["members"]
        base = self.p.runtime.source / m.VENV
        for i in range(8192 - start):
            (base / str(i)).touch()
        manifest, trusted = self.p.capture(budget=BUDGET)
        self.assertEqual(len(manifest["sets"]["R"]["inventory"]), 8192)
        self.p.verify(manifest, trusted)
        self.p.restore_runtime(manifest, trusted)
        self.assertEqual(len(r.inventory(self.p.runtime.stage)), 8192)

    def test_metadata_limit_before_publish(self):
        populate(self.p)
        with patch.object(r, "MANIFEST_LIMIT", 256), self.assertRaisesRegex(r.Blocked, "manifest size"):
            self.p.capture(budget=BUDGET)
        self.assertEqual(list(self.p.volume.iterdir()), [])

    def test_symlink_tmpdir_canonical_bind(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp).resolve() / "d"
            real.mkdir()
            alias = real.with_name("a")
            alias.symlink_to(real, target_is_directory=True)
            with patch.dict(os.environ, TMPDIR=str(alias)), patch.object(tempfile, "tempdir", None):
                self.assertEqual(Path(tempfile.gettempdir()), alias)
                pair = m.MultiRootPair()
            try:
                populate(pair)
                point = pair.runtime.root.resolve() / "layout" / m.VENV / "bin"
                data = table(mountline(point))
                with patch.object(m, "read_mounts", return_value=data), patch.object(r, "_pump") as pump:
                    with self.assertRaisesRegex(r.Blocked, "unexpected mount"):
                        pair.capture(budget=BUDGET)
                pump.assert_not_called()
                self.assertEqual(list(pair.volume.iterdir()), [])
                self.assertEqual(pair.state.root.parent, real)
                self.assertEqual(pair.runtime.root.parent, real)
                alias.unlink()
                pair.verify(*pair.capture(budget=BUDGET))
            finally:
                pair.cleanup()
            self.assertEqual(list(real.iterdir()), [])

    def test_manifest_estimate_matches_encoded_inventories(self):
        populate(self.p)
        item = self.p.runtime.source / m.VENV / 'sample-"雪"'
        item.write_bytes(b"data")
        os.setxattr(item, "user.example", b"metadata")
        with patch.object(os, "getxattr", side_effect=AssertionError("xattr value read")):
            plan = self.p.preflight(budget=BUDGET)
        manifest, _ = self.p.capture(budget=BUDGET)
        for role, entry in manifest["sets"].items():
            self.assertEqual(plan["sets"][role]["inventory_bytes"],
                             len(r.canonical(entry["inventory"])))
        self.assertLessEqual(plan["manifest_minimum"], len(r.canonical(manifest)))

    def test_long_names_over_manifest_limit_before_tar(self):
        populate(self.p)
        for box, name in ((self.p.runtime, m.VENV), (self.p.state, m.STATE)):
            # JSON ASCII escaping makes 80 three-byte characters 480 bytes.
            for i in range(7000):
                (box.source / name / ("雪" * 78 + str(i))).touch()
        plan = self.p.preflight(budget=BUDGET)
        self.assertEqual(plan["problems"], ["manifest size"])
        self.assertGreater(plan["manifest_minimum"], r.MANIFEST_LIMIT)
        self.blocked("manifest size")
