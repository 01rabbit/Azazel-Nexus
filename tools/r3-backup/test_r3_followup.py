"""Independent follow-up against c09fe2e9. Synthetic, disposable Linux only."""
import datetime as dt
import os
import shutil
import unittest
from unittest.mock import patch

import azazel_r3_backup_review as r
from test_r3 import archive, encode, rows, tarfile


class Views(unittest.TestCase):
    def test_states(self):
        for start in r.STEPS[:-2]:
            with self.subTest(start=start), self.assertRaises(r.Blocked):
                r.advance(start, "READY")
        with self.assertRaises(r.Blocked):
            r.advance("INVALID", "VERIFIED")
        self.assertEqual(r.advance("RESTORE_TESTED", "READY"), "READY")

    def test_scope_descendants(self):
        for path in r.PROTECTED:
            for suffix in ("", "/child"):
                with self.subTest(path=path, suffix=suffix), self.assertRaises(r.Blocked):
                    r.check_scope(path + suffix)
        for path in ("/etc/azazel/node.yaml", "/etc/azazel/commissioning-old"):
            r.check_scope(path)

    def test_ledger_boundaries(self):
        events = rows(5)
        old = r.ledger([encode(events)])
        self.assertEqual([x[0] for x in old], list(range(1, 6)))
        r.retained(old, old)
        partial = encode(events) + b'{"sequence":6'
        with self.assertRaisesRegex(r.Blocked, "partial row"):
            r.ledger([partial])
        for field in events[0]:
            damaged = rows(5)
            del damaged[0][field]
            with self.subTest(field=field), self.assertRaisesRegex(r.Blocked, "schema"):
                r.ledger([encode(damaged)])
        for modified in (events[:2] + events[3:], events[2:]):
            with self.assertRaises(r.Blocked):
                r.retained(old, r.ledger([encode(modified)]))

    def test_approval_boundaries(self):
        now = dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc)
        for offset in (-1, 0, 1):
            stamp = (now + dt.timedelta(seconds=offset)).isoformat()
            if offset > 0:
                r.approval(stamp, now)
            else:
                with self.assertRaisesRegex(r.Blocked, "expiry"):
                    r.approval(stamp, now)

    def test_live_preservation(self):
        base = dict(generation=1, approval_seq=1, security_epoch=1, time_floor=1)
        live = dict(base, approval_seq=2)
        r.security(base, base)
        r.security(base, live, live)
        for field in base:
            missing = base.copy()
            del missing[field]
            with self.subTest(field=field), self.assertRaisesRegex(r.Blocked, "numeric"):
                r.security(base, missing)
        history = [r.ledger([encode(rows(n))]) for n in (1, 3, 4)]
        opts = dict(states=[base, live, live], history=history, expected=["u"],
                    enabled=["u"], compatible=True, audit_ok=True, interrupted=False)
        r.recovery_review(**opts)
        with self.assertRaisesRegex(r.Blocked, "rollback"):
            r.recovery_review(**{**opts, "states": [base, live, base]})
        with self.assertRaisesRegex(r.Blocked, "history changed"):
            r.recovery_review(**{**opts, "history": history[:2] + [history[0]]})

    def test_recovery_rejects_each_regression(self):
        # A restored value equal to the backup still loses a live advance.
        backup = dict(generation=1, approval_seq=1, security_epoch=1, time_floor=1)
        history = [r.ledger([encode(rows(n))]) for n in (1, 2, 3)]
        for field in backup:
            live = {**backup, field: 2}
            args = dict(history=history, expected=["u"], enabled=["u"],
                        compatible=True, audit_ok=True, interrupted=False)
            with self.subTest(field=field):
                r.recovery_review(states=[backup, live, live], **args)
                with self.assertRaisesRegex(r.Blocked, "rollback"):
                    r.recovery_review(states=[backup, live, backup], **args)

    def test_inventory_delta(self):
        for field in ("uid", "gid", "attrs", "mode", "sha256", "target"):
            with self.subTest(field=field):
                before = {"a": {field: "old"}}
                self.assertEqual(r.delta(before, before)["changed"], [])
                self.assertEqual(r.delta(before, {"a": {field: "new"}})["changed"], ["a"])
        self.assertEqual(r.delta({"mock.service": "A"}, {"mock.service": "B"})["changed"],
                         ["mock.service"])

    def test_corrupt_tar_contract(self):
        with self.assertRaisesRegex(r.Blocked, "invalid tar"):
            r.inspect_tar(b"corrupt")

    def test_logical_scope(self):
        self.assertEqual(r.check_scope("/var/lib/azazel", ["/var/lib/azazel/secrets"]),
                         ("secrets",))
        self.assertEqual(r.check_scope("/etc/azazel"), ("commissioning",))
        for root in ("/etc", "/var/lib"):
            with self.assertRaises(r.Blocked):
                r.check_scope(root)
        leaked = archive(("secrets/sample", tarfile.REGTYPE, "", 0o600))
        with self.assertRaisesRegex(r.Blocked, "excluded member"):
            r.inspect_tar(leaked, ("secrets",))

    def test_member_limits(self):
        entry = ("a", tarfile.REGTYPE, "", 0o600)
        data = archive(entry, ("b", *entry[1:]))
        with patch.object(r, "LIMIT", len(data)):
            r.inspect_tar(data)
        with patch.object(r, "LIMIT", len(data) - 1), self.assertRaisesRegex(r.Blocked, "size"):
            r.inspect_tar(data)


class Files(unittest.TestCase):
    def setUp(self):
        self.box = r.Sandbox()
        self.addCleanup(self.box.cleanup)

    def test_tree_change(self):
        b = self.box
        original = r.inventory(b.source)
        self.assertEqual(original, r.inventory(b.source))
        b.sample.unlink()
        extra = b.source / "new_module.py"
        extra.write_bytes(b"# fixture")
        delta = r.delta(original, r.inventory(b.source))
        self.assertEqual(delta["missing"], [b.sample.name])
        self.assertEqual(delta["added"], [extra.name])
        self.assertEqual(delta["changed"], [])

    def test_xattr_change(self):
        b = self.box
        original = r.inventory(b.source)
        os.setxattr(b.sample, "user.r3test", b"x")
        self.assertEqual(r.delta(original, r.inventory(b.source))["changed"], [b.sample.name])

    def test_concurrent_edit(self):
        b = self.box
        original = r.sha

        def mutate(data):
            b.sample.write_bytes(b"changed size")
            return original(data)

        with patch.object(r, "sha", mutate), self.assertRaisesRegex(r.Blocked, "concurrent"):
            r.inventory(b.source)

    def test_bad_password(self):
        for pw in (b"", b"short", b"x" * 257, b"x" * 20 + b"\n", b"x" * 20 + b"\0"):
            with self.subTest(length=len(pw)), self.assertRaisesRegex(r.Blocked, "password"):
                r.crypt(self.box.home, b"mock", pw)


@unittest.skipUnless(all(shutil.which(x, path="/usr/bin:/bin") for x in ("tar", "zstd", "gpg")),
                     "requires GNU tar, GnuPG and zstd")
class Transport(unittest.TestCase):
    def setUp(self):
        self.box = r.Sandbox()
        self.addCleanup(self.box.cleanup)

    def test_excluded_subtree(self):
        for logical, child in (("/var/lib/azazel", "secrets"), ("/etc/azazel", "commissioning")):
            with self.subTest(logical=logical):
                b = r.Sandbox(logical_root=logical)
                self.addCleanup(b.cleanup)
                protected = b.source / child
                protected.mkdir()
                (protected / "marker").write_bytes(b"fixture")
                (b.source / (child + "-old")).write_bytes(b"keep")
                bundle = b.capture()
                self.assertNotIn(child, bundle[0]["inventory"])
                b.restore(*bundle)
                self.assertFalse((b.stage / child).exists())
                self.assertTrue((b.stage / (child + "-old")).is_file())

    def test_numeric_owner_options(self):
        b = self.box
        with patch.object(r, "tool", wraps=r.tool) as calls:
            b.restore(*b.capture())
        commands = [c.args[0] for c in calls.call_args_list if c.args[0][0] == "tar"]
        self.assertEqual(len(commands), 2)
        for cmd in commands:
            self.assertIn("--numeric-owner", cmd)
            self.assertIn("--xattrs-include=*", cmd)

    def test_transport(self):
        b = self.box
        raw = b"synthetic fixture\n" * 64
        compressed = r.tool(["zstd", "-q", "-c"], raw)
        self.assertEqual(r.tool(["zstd", "-q", "-dc"], compressed), raw)
        encrypted = r.crypt(b.home, compressed, b.password)
        self.assertNotEqual(encrypted, compressed)
        self.assertEqual(r.crypt(b.home, encrypted, b.password, True), compressed)
        self.assertNotEqual(r.sha(raw), r.sha(raw + b"x"))
        # Change the integrity trailer, bypassing the outer digest check.
        damaged = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
        for invalid in (damaged, b""):
            with self.subTest(size=len(invalid)), self.assertRaises(r.Blocked):
                r.crypt(b.home, invalid, b.password, True)

    def test_restore_checks(self):
        b = self.box
        m, data, trusted = b.capture()
        # Simulate a trusted producer with inconsistent metadata.
        bad = dict(m, archive="0" * 64)
        with self.assertRaisesRegex(r.Blocked, "plaintext"):
            b.restore(bad, data, r.fingerprint(bad))
        self.assertFalse(b.stage.exists())
        with self.assertRaisesRegex(r.Blocked, "manifest"):
            b.restore(dict(m, inventory={}), data, trusted)
        self.assertFalse(b.stage.exists())
        bad = dict(m, inventory={})
        with self.assertRaisesRegex(r.Blocked, "restore drift"):
            b.restore(bad, data, r.fingerprint(bad))
        self.assertTrue(b.stage.exists())  # failed staging requires disposal

    def test_destination_collision(self):
        b = self.box
        bundle = b.capture()
        b.stage.mkdir()
        marker = b.stage / "keep"
        marker.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            b.restore(*bundle)
        self.assertEqual(marker.read_bytes(), b"original")
