"""Synthetic evidence only. Exercise classification without deleting files."""
import copy
import shutil
import stat
import unittest
from unittest.mock import patch

import azazel_r3_backup_review as r
from recovery_review import review_runtime


def regular(value):
    return dict(mode=stat.S_IFREG | 0o600, uid=1000, gid=1000, attrs={}, sha256=r.sha(value))


@unittest.skipUnless(shutil.which("tar", path="/usr/bin:/bin"), "requires GNU tar")
class Recovery(unittest.TestCase):
    def setUp(self):
        self.pair = r.StreamPair()
        self.addCleanup(self.pair.cleanup)
        (self.pair.runtime.source / "meta").mkdir()
        (self.pair.runtime.source / "meta" / "old").touch()
        self.bundle = self.pair.capture(budget=2**20)
        self.old = self.bundle[0]["sets"]["R"]["inventory"]
        self.live = copy.deepcopy(self.old)
        self.live["added"] = regular(b"new")
        self.post = copy.deepcopy(self.live)

    def review(self, **kwargs):
        args = dict(targets=["added"], post=self.post, steps_complete=True,
                    wheel_records=["added"])
        args.update(kwargs)
        before = copy.deepcopy(self.live)
        result = review_runtime(self.pair, self.bundle, self.live, **args)
        self.assertEqual(before, self.live)
        return result

    def test_record_or_fixed_target(self):
        self.assertEqual(self.review()["attributed_addition"], ["added"])
        result = self.review(wheel_records=[], installer_files=["added"])
        self.assertEqual(result["attributed_addition"], ["added"])

    def test_no_post_no_attribution(self):
        for complete in (True, False):
            result = self.review(steps_complete=complete, post=None)
            self.assertEqual(result["attributed_addition"], [])
            self.assertEqual(result["owner_review"], ["added"])

    def test_incomplete_rejects_late_listing(self):
        with self.assertRaisesRegex(r.Blocked, "completed install"):
            self.review(steps_complete=False)

    def test_unattributed_or_out_of_scope(self):
        for opts in (dict(wheel_records=[]), dict(targets=[]), dict(post=self.old)):
            self.assertEqual(self.review(**opts)["owner_review"], ["added"])

    def test_changed_after_post(self):
        for change in (dict(sha256=r.sha(b"edited")), dict(uid=2000),
                       dict(attrs={"user.after": "changed"})):
            self.live["added"] = dict(self.post["added"], **change)
            self.assertEqual(self.review()["owner_review"], ["added"])

    def test_metadata_only(self):
        self.live["meta"]["mode"] ^= 0o010
        self.live["meta/old"] = regular(b"changed")
        self.post["meta"] = dict(self.live["meta"])
        out = self.review(metadata_only=["meta"])
        self.assertEqual(out["metadata_only"], ["meta"])
        self.assertEqual(out["owner_review"], ["meta/old"])
        with self.assertRaisesRegex(r.Blocked, "metadata boundary"):
            self.review(targets=["meta/old"], metadata_only=["meta"])

    def test_restore_only_existing_targets(self):
        del self.live["mock-service"]
        del self.post["mock-service"]
        out = self.review(targets=["mock-service"])
        self.assertEqual(out["restore_file"], ["mock-service"])
        self.live["mock-service"] = dict(self.live["current"])
        self.assertIn("mock-service", self.review(targets=["mock-service"])["owner_review"])

    def test_missing_or_link_ancestor(self):
        del self.live["meta/old"]
        self.live["meta"] = dict(self.live["current"])
        out = self.review(targets=["meta/old"])
        self.assertEqual(out["restore_file"], [])
        self.live["meta/old"] = regular(b"changed")
        with self.assertRaisesRegex(r.Blocked, "parent"):
            self.review()

    def test_dist_info_prompt(self):
        name = "azazel_nexus-0.10.0a1.dist-info"
        self.live[name] = dict(self.live["meta"])
        out = self.review(post=None, steps_complete=False)
        self.assertEqual(out["version_conflicts"], [name])
        self.assertIn(name, out["owner_review"])

    def test_bad_target_and_exclusions(self):
        for name in (".", "../etc", "/abs", "a//b", "a/./b"):
            with self.subTest(name=name), self.assertRaises(r.Blocked):
                self.review(targets=[name])
        with self.assertRaisesRegex(r.Blocked, "state overlap"):
            r.StreamPair(runtime_root="/etc/azazel")
        from recovery_review import _tree
        self.live["commissioning"] = regular(b"protected")
        with self.assertRaisesRegex(r.Blocked, "excluded"):
            _tree(self.live, ("commissioning",))

    def test_fail_before_classification_on_state_corruption(self):
        (self.pair.volume / "pair" / "S.tar").write_bytes(b"bad")
        with patch("recovery_review._tree") as tree, self.assertRaises(r.Blocked):
            self.review()
        tree.assert_not_called()

    def test_operator_edit_after_install(self):
        self.post["mock-service"] = regular(b"installed")
        self.live["mock-service"] = regular(b"operator edit")
        out = self.review(targets=["mock-service"])
        self.assertNotIn("mock-service", out["restore_file"])
        self.assertIn("mock-service", out["owner_review"])

    def test_operator_removal_after_install(self):
        del self.live["mock-service"]
        out = self.review(targets=["mock-service"])
        self.assertIn("mock-service", out["owner_review"])
        self.assertFalse(out["restore_file"])

    def test_metadata_changed_after_install(self):
        self.live["meta"]["gid"] += 1
        out = self.review(metadata_only=["meta"])
        self.assertFalse(out["metadata_only"])
        self.assertIn("meta", out["owner_review"])

    def test_unchanged_install_and_interrupted_cases(self):
        self.live["mock-service"] = regular(b"installed")
        for opts in (dict(post=self.live), dict(post=None, steps_complete=False)):
            out = self.review(targets=["mock-service"], **opts)
            self.assertEqual(out["restore_file"], ["mock-service"])
            self.assertIn("added", out["owner_review"])
