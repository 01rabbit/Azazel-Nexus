"""#649 metadata-only tests for disposable Linux workspaces."""
import copy
import errno
import os
import shutil
import unittest
from unittest.mock import patch

import azazel_r3_backup_review as r
import procedure_pair as p
from test_multi_root import BUDGET, populate


@unittest.skipUnless(shutil.which("tar", path="/usr/bin:/bin"), "requires GNU tar")
class Procedure(unittest.TestCase):
    def setUp(self):
        self.pair = p.ProcedurePair()
        self.addCleanup(self.pair.cleanup)
        populate(self.pair)
        self.key = "data/azazel/mission-packs"
        self.path = self.pair.permissions / self.key
        self.path.chmod(0o2750)

    def capture(self):
        return self.pair.capture(budget=BUDGET)

    def test_metadata_without_children(self):
        marker = "unlisted-private-child"
        os.mkfifo(self.path / marker)
        (self.path / "link").symlink_to("/never-follow")
        os.setxattr(self.path, "user.example", b"unlisted-xattr")
        manifest, trust = self.capture()
        self.assertNotIn(marker.encode(), r.canonical(manifest))
        self.assertNotIn(b"user.example", r.canonical(manifest))
        rows = manifest["context"]["runtime_permissions"]
        self.assertEqual(set(rows), set(p.DIRECTORIES))
        self.assertEqual(set(rows[self.key]), {"uid", "gid", "mode", "acl"})
        self.assertEqual(rows[self.key]["mode"], 0o2750)
        self.pair.restore_runtime(manifest, trust)
        self.assertFalse((self.pair.runtime.stage / "data").exists())
        self.assertFalse(self.pair.state.stage.exists())

    def test_descriptor_walk_does_not_enumerate(self):
        with patch.object(os, "scandir", side_effect=AssertionError("walk")), \
                patch.object(os, "listdir", side_effect=AssertionError("list")):
            self.assertEqual(p._read_permissions(self.pair.permissions)[self.key]["mode"], 0o2750)

    def test_parent_link_rejected(self):
        path = self.pair.permissions / "data"
        path.rename(self.pair.permissions / "moved")
        path.symlink_to("moved")
        with patch.object(r, "_pump") as pump, self.assertRaisesRegex(r.Blocked, "unavailable"):
            self.capture()
        pump.assert_not_called()

    def test_acl_error_is_not_absence(self):
        with patch.object(os, "getxattr", side_effect=OSError(errno.EACCES, "denied")):
            with self.assertRaisesRegex(r.Blocked, "unavailable"):
                self.pair.observe_permissions()

    @unittest.skipUnless(shutil.which("setfacl", path="/usr/bin:/bin"), "requires acl")
    def test_access_and_default_acl(self):
        r.tool(["setfacl", "-m", "u:65534:r--,d:u:65534:r-x", str(self.path)])
        bundle = self.capture()
        acl = bundle[0]["context"]["runtime_permissions"][self.key]["acl"]
        self.assertEqual(set(acl), set(p.ACLS))
        self.assertEqual(self.pair.review_permissions(bundle)["owner_review"], [])
        r.tool(["setfacl", "-k", str(self.path)])
        self.assertIn(self.key, self.pair.review_permissions(bundle)["owner_review"])

    def test_drift_during_capture(self):
        original = r._pump

        def mutate(*args):
            result = original(*args)
            self.path.chmod(0o700)
            return result

        with patch.object(r, "_pump", mutate), self.assertRaisesRegex(r.Blocked, "permission drift"):
            self.capture()
        self.assertEqual(list(self.pair.volume.iterdir()), [])

    def test_post_edit_not_overwritten(self):
        bundle = self.capture()
        self.path.chmod(0o755)
        post = self.pair.observe_permissions()
        self.assertIn(self.key, self.pair.review_permissions(bundle, post=post)["metadata_only"])
        self.path.chmod(0o700)
        self.assertIn(self.key, self.pair.review_permissions(bundle, post=post)["owner_review"])
        self.assertEqual(self.path.stat().st_mode & 0o7777, 0o700)

    def test_unexpected_fields_and_scope(self):
        rows = self.pair.observe_permissions()
        for bad in (dict(rows, extra={}), {**rows, self.key: dict(rows[self.key], content="x")},
                    {**rows, self.key: dict(rows[self.key], uid=True)},
                    {**rows, self.key: dict(rows[self.key], acl={p.ACLS[0]: "!"})}):
            with self.assertRaises(r.Blocked):
                p._validate(bad)

    def test_fresh_session_uses_stored_context(self):
        manifest, trusted = self.capture()
        fresh = p.ProcedurePair()
        self.addCleanup(fresh.cleanup)
        shutil.copytree(self.pair.volume / "pair", fresh.volume / "pair")
        (fresh.permissions / self.key).chmod(0o700)
        recovered = fresh.resume(trusted)
        self.assertEqual(recovered[0], manifest)
        self.assertIn(self.key, fresh.review_permissions(recovered)["owner_review"])
        altered = copy.deepcopy(manifest)
        altered["context"]["runtime_permissions"][self.key]["mode"] = 0
        with self.assertRaisesRegex(r.Blocked, "manifest"):
            fresh.verify(altered, trusted)
