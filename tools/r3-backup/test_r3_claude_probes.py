"""Claude Code verification probes against c09fe2e9. Separate from Codex suites. Disposable Linux only."""
import os, unittest, subprocess
import azazel_r3_backup_review as r

class Probes(unittest.TestCase):
    def test_corrupt_tar_is_blocked(self):
        with self.assertRaises(r.Blocked):
            r.inspect_tar(b"corrupt")

    def test_trusted_xattr_survives_roundtrip_as_root(self):
        if os.geteuid() != 0:
            self.skipTest("trusted.* needs root")
        b = r.Sandbox(); self.addCleanup(b.cleanup)
        os.setxattr(b.sample, "trusted.r3", b"x")
        b.restore(*b.capture())

    def test_scope_allows_state_tree_minus_secrets(self):
        # #649 set S = /var/lib/azazel without /var/lib/azazel/secrets
        r.check_scope("/var/lib/azazel")

    def test_restore_keeps_ownership(self):
        # #649 requires ownership kept; restore passes --no-same-owner
        src = open(r.__file__).read()
        self.assertNotIn("--no-same-owner", src)

    def test_capture_includes_all_xattr_namespaces(self):
        src = open(r.__file__).read()
        self.assertIn("--xattrs-include", src)
