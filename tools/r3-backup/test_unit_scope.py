"""Unit selection on synthetic data. Never follows links from the stage."""
import os
import shutil
import unittest
from unittest.mock import patch

import azazel_r3_backup_review as r
from test_multi_root import BUDGET, populate
from unit_scope import SYSTEM, VENDOR, WANTS, UnitPair


@unittest.skipUnless(shutil.which("tar", path="/usr/bin:/bin"), "requires GNU tar")
class Selection(unittest.TestCase):
    def setUp(self):
        self.p = UnitPair()
        self.addCleanup(self.p.cleanup)
        populate(self.p)
        self.source = self.p.runtime.source
        for name, target in self.p._links("R").items():
            if name.startswith(WANTS + "/"):
                (self.source / target.lstrip("/")).touch()

    def capture(self):
        return self.p.capture(budget=BUDGET)

    def blocked(self, cause):
        with patch.object(r, "_pump") as pump, self.assertRaisesRegex(r.Blocked, cause):
            self.capture()
        pump.assert_not_called()
        self.assertEqual(list(self.p.volume.iterdir()), [])

    def test_filtered_capture_and_separate_resume(self):
        drop = SYSTEM + "/azazel-fixture-00.service.d/override.conf"
        path = self.source / drop
        path.parent.mkdir()
        path.write_bytes(b"fixture")
        for key in (SYSTEM + "/other.service", VENDOR + "/not-azazel.service",
                    SYSTEM + "/service-azazel.timer", WANTS + "/elsewhere.service"):
            (self.source / key).write_bytes(b"unrelated")
        other = self.source / SYSTEM / "unused.target.wants"
        other.mkdir()
        (other / "name.service").symlink_to("/usr/lib/systemd/system/name.service")
        m, trusted = self.capture()
        rows = m["sets"]["R"]["inventory"]
        self.assertIn(drop, rows)
        self.assertIn(VENDOR + "/azazel-fixture-00.service", rows)
        for marker in (b"not-azazel", b"other.service", b"service-azazel", b"elsewhere", b"unused.target"):
            self.assertNotIn(marker, r.canonical(m))
        other_pair = UnitPair()
        self.addCleanup(other_pair.cleanup)
        shutil.copytree(self.p.volume / "pair", other_pair.volume / "pair")
        other_pair.restore_runtime(*other_pair.resume(trusted))
        self.assertEqual(r.inventory(other_pair.runtime.stage), rows)
        self.assertEqual((other_pair.runtime.stage / drop).read_bytes(), b"fixture")
        self.assertFalse(other_pair.state.stage.exists())

    def test_unrelated_subtree_not_read(self):
        folder = self.source / SYSTEM / "unrelated.service.d"
        folder.mkdir()
        os.mkfifo(folder / "ignored")
        self.p.verify(*self.capture())

    def test_literal_exclusion(self):
        (self.source / SYSTEM / "*").touch()
        (self.source / SYSTEM / "azazel-test.socket").touch()
        m, _ = self.capture()
        self.assertIn(SYSTEM + "/azazel-test.socket", m["sets"]["R"]["inventory"])
        self.assertNotIn(SYSTEM + "/*", m["sets"]["R"]["inventory"])

    def test_unapproved_alias(self):
        (self.source / WANTS / "other.service").symlink_to("/usr/lib/systemd/system/azazel-fixture-00.service")
        self.blocked("unit alias")

    def test_unapproved_wants(self):
        folder = self.source / SYSTEM / "unknown.target.wants"
        folder.mkdir()
        (folder / "azazel-extra.service").symlink_to("/dev/null")
        self.blocked("unapproved enable")

    def test_wants_as_link(self):
        (self.source / SYSTEM / "foreign.target.wants").symlink_to("/never-follow")
        self.blocked("wants directory")

    def test_changed_mask(self):
        path = self.source / SYSTEM / "azazel-fixture-mask0.service"
        path.unlink()
        path.symlink_to("/dev/zero")
        self.blocked("symlink")

    def test_omission_list_drift(self):
        self.p.preflight(budget=BUDGET)
        (self.source / VENDOR / "unrelated.socket").touch()
        self.blocked("selection drift")

    def test_oversized_exclusion_list(self):
        for i in range(300):
            (self.source / VENDOR / ("x" * 220 + str(i))).touch()
        self.blocked("selection budget")

    def test_local_alias_outside_wants(self):
        (self.source / SYSTEM / "nexus.service").symlink_to(
            "/usr/lib/systemd/system/azazel-fixture-00.service")
        self.blocked("unapproved unit alias")

    def test_vendor_alias_relative(self):
        (self.source / VENDOR / "alias.service").symlink_to("azazel-fixture-00.service")
        self.blocked("unapproved unit alias")

    def test_vendor_wants(self):
        folder = self.source / VENDOR / "multi-user.target.wants"
        folder.mkdir()
        (folder / "azazel-fixture-00.service").symlink_to("../azazel-fixture-00.service")
        self.blocked("unapproved enable")

    def chain(self, folder):
        (folder / "first.service").symlink_to("/etc/systemd/system/bridge.service")
        (self.source / SYSTEM / "bridge.service").symlink_to(
            "/usr/lib/systemd/system/azazel-fixture-00.service")
        self.blocked("unapproved unit alias")

    def test_chain_in_known_wants(self):
        self.chain(self.source / WANTS)

    def test_chain_in_other_wants(self):
        folder = self.source / SYSTEM / "multi-user.target.wants"
        folder.mkdir()
        self.chain(folder)

    def test_unrelated_cycle_never_followed(self):
        base = self.source / VENDOR
        (base / "one.service").symlink_to("two.service")
        (base / "two.service").symlink_to("one.service")
        manifest, trusted = self.capture()
        self.p.verify(manifest, trusted)
        for name in ("one.service", "two.service"):
            self.assertNotIn(VENDOR + "/" + name, manifest["sets"]["R"]["inventory"])
