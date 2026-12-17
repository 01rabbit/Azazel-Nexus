"""Run via unittest in a disposable, unprivileged Linux environment."""
import datetime as dt
import io
import json
import os
import shutil
import stat
import tarfile
import unittest
from unittest.mock import patch

import azazel_r3_backup_review as r


def rows(n):
    return [dict(sequence=i, event_hash=str(i), previous_hash=str(i-1), event={})
            for i in range(1, n+1)]


def encode(items):
    return b"".join(json.dumps(i).encode() + b"\n" for i in items)


def archive(*entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, kind, target, mode in entries:
            member = tarfile.TarInfo(name)
            member.type, member.linkname, member.mode = kind, target, mode
            tar.addfile(member)
    return out.getvalue()


class Checks(unittest.TestCase):
    def test_states(self):
        for a, b in zip(r.STEPS, r.STEPS[1:]):
            self.assertEqual(r.advance(a, b), b)
        for state in (*r.STEPS[:-2], "INVALID", "INCOMPLETE"):
            with self.subTest(state=state), self.assertRaises(r.Blocked):
                r.advance(state, "READY")
        self.assertEqual(r.advance("CAPTURING", "INCOMPLETE"), "INCOMPLETE")

    def test_scope(self):
        r.check_scope("/mock/data")
        for root, child in (("/etc/azazel", "commissioning"), ("/var/lib/azazel", "secrets")):
            with self.subTest(root=root):
                protected = root + "/" + child
                self.assertEqual(r.check_scope(root), (child,))
                self.assertEqual(r.check_scope(root, [protected]), (child,))
                for direct in (protected, protected + "/nested"):
                    with self.assertRaises(r.Blocked):
                        r.check_scope(direct)
                with self.assertRaises(r.Blocked):
                    r.check_scope(root, [protected, root + "/unexpected"])
        for root in (*r.PROTECTED, "/", "/etc", "/var/lib", "relative", "/opt/../etc",
                     "/var/lib/azazel/secrets/nested"):
            with self.subTest(root=root), self.assertRaises(r.Blocked):
                r.check_scope(root)
        for mount in ("/mock", "/mock/bind"):
            with self.assertRaises(r.Blocked):
                r.check_scope("/mock", [mount])

    def test_policy(self):
        r.check_policy(b"policy", b"policy")
        for a, b in [(b"a", b"b"), (b"", b"")]:
            with self.assertRaises(r.Blocked):
                r.check_policy(a, b)

    def test_delta(self):
        self.assertEqual(r.delta({"old": 1, "unit": 2}, {"module": 3, "unit": 4}),
                         dict(added=["module"], missing=["old"], changed=["unit"]))

    def test_bad_rows(self):
        for item in (dict(sequence=3), dict(previous_hash="bad"), dict(sequence=True),
                     dict(event_hash="")):
            data = rows(2)
            data[1].update(item)
            with self.subTest(item=item), self.assertRaises(r.Blocked):
                r.ledger([encode(data)])
        for raw in (b"{}\n", b"invalid\n", encode(rows(1)).rstrip()):
            with self.assertRaises(ValueError):
                r.ledger([raw])

    def test_segment_and_prefix(self):
        a, b = rows(2), rows(4)
        first = r.ledger([encode(a)])
        extended = r.ledger([encode(a), encode(b[2:])])
        self.assertEqual(extended, r.ledger([encode(b)]))
        r.retained(first, extended)
        b[0]["event"] = {"changed": True}
        for old, new in [(extended, first), (first, r.ledger([encode(b)])),
                         (extended, extended[1:]), ([], first)]:
            with self.assertRaises(r.Blocked):
                r.retained(old, new)

    def test_security_fields(self):
        # Independent contract: dropping a field must not silently shrink the tests.
        self.assertCountEqual(r.SECURITY_FIELDS, (
            "generation", "approval_seq", "security_epoch", "time_floor",
        ))

    def test_security(self):
        s = dict(generation=3, approval_seq=3, security_epoch=3, time_floor=3)
        for k in s:
            newer = {**s, k: 4}
            r.security(s, newer, newer)
            for v in (3, None, False, "4"):
                with self.subTest(key=k, value=v), self.assertRaises(r.Blocked):
                    r.security(s, newer, {**s, k: v})

    def test_expiry(self):
        now = dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc)
        r.approval("2030-01-01T09:00:01+09:00", now)
        for value in ("2030-01-01T00:00:00Z", "2029-01-01T00:00:00Z",
                      "2030-01-02T00:00:00", "bad"):
            with self.assertRaises(ValueError):
                r.approval(value, now)

    def test_recovery(self):
        args = dict(states=[dict.fromkeys(("generation", "approval_seq", "security_epoch", "time_floor"), i) for i in (1, 2, 2)],
                    history=[r.ledger([encode(rows(n))]) for n in (1, 2, 3)],
                    expected=["a"], enabled=["a"], compatible=True, audit_ok=True,
                    interrupted=False)
        r.recovery_review(**args)
        for change in (dict(enabled=["a", "b"]), dict(enabled=[]), dict(audit_ok=False),
                       dict(compatible=None), dict(interrupted=True),
                       dict(history=args["history"][::-1])):
            with self.subTest(change=change), self.assertRaises(r.Blocked):
                r.recovery_review(**{**args, **change})

    def test_tar_policy(self):
        regular = ("file", tarfile.REGTYPE, "", 0o600)
        r.inspect_tar(archive(regular))
        link = ("link", tarfile.SYMTYPE, "file", 0o777)
        for entries in ([], [regular, regular], [regular, ("./file", *regular[1:])],
                        [link, ("link/sub", *regular[1:])],
                        [("file/sub", *regular[1:]), regular]):
            with self.subTest(entries=entries), self.assertRaises(r.Blocked):
                r.inspect_tar(archive(*entries))
        for name in ("/outside", "../outside", "a/../../b", "a\\b"):
            with self.assertRaises(r.Blocked):
                r.inspect_tar(archive((name, *regular[1:])))
        for target in ("/outside", "../outside", ""):
            with self.assertRaises(r.Blocked):
                r.inspect_tar(archive(("link", tarfile.SYMTYPE, target, 0o777)))
        for kind in (tarfile.CHRTYPE, tarfile.FIFOTYPE, tarfile.LNKTYPE, tarfile.BLKTYPE):
            with self.assertRaises(r.Blocked):
                r.inspect_tar(archive(("special", kind, "file", 0o600)))
        for mode in (0o4755, 0o2755):
            with self.assertRaises(r.Blocked):
                r.inspect_tar(archive(("bin", tarfile.REGTYPE, "", mode)))
        with self.assertRaises(r.Blocked):
            r.inspect_tar(b"corrupt")
        with patch.object(r, "LIMIT", 100), self.assertRaises(r.Blocked):
            r.inspect_tar(archive(regular))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.box = r.Sandbox()
        self.addCleanup(self.box.cleanup)

    def test_inventory(self):
        box = self.box
        old = r.inventory(box.source)
        box.sample.chmod(0o700)
        self.assertIn("mock-service", r.delta(old, r.inventory(box.source))["changed"])
        box.sample.write_bytes(b"new")
        self.assertNotEqual(old["mock-service"]["sha256"],
                            r.inventory(box.source)["mock-service"]["sha256"])
        link = box.source / "current"
        link.unlink()
        link.symlink_to("other")
        self.assertIn("current", r.delta(old, r.inventory(box.source))["changed"])
        os.mkfifo(box.source / "fifo")
        with self.assertRaises(r.Blocked):
            r.inventory(box.source)


@unittest.skipUnless(all(shutil.which(x, path="/usr/bin:/bin") for x in ("tar", "gpg", "zstd")),
                     "requires GNU tar, GnuPG and zstd")
class Roundtrip(unittest.TestCase):
    def setUp(self):
        self.box = r.Sandbox()
        self.addCleanup(self.box.cleanup)

    def test_roundtrip(self):
        b = self.box
        before = r.inventory(b.source)
        bundle = b.capture()
        b.restore(*bundle)
        self.assertEqual(r.inventory(b.stage), before)
        self.assertEqual(r.inventory(b.source), before)
        with self.assertRaises(FileExistsError):
            b.restore(*bundle)

    def test_metadata(self):
        b = self.box
        shared = b.source / "shared"
        shared.mkdir()
        shared.chmod(0o2750)
        os.setxattr(b.sample, "user.r3", b"synthetic")
        b.restore(*b.capture())
        self.assertEqual(stat.S_IMODE((b.stage / "shared").stat().st_mode), 0o2750)
        self.assertEqual(os.getxattr(b.stage / b.sample.name, "user.r3"), b"synthetic")

    @unittest.skipUnless(shutil.which("setfacl", path="/usr/bin:/bin"), "requires acl")
    def test_acl(self):
        b = self.box
        shared = b.source / "shared"
        shared.mkdir()
        r.tool(["setfacl", "-m", "u:65534:r--", str(b.sample)])
        r.tool(["setfacl", "-m", "d:u:65534:r-x", str(shared)])
        b.restore(*b.capture())
        for p, key in [(shared, "system.posix_acl_default"), (b.sample, "system.posix_acl_access")]:
            self.assertEqual(os.getxattr(p, key), os.getxattr(b.stage / p.name, key))

    def test_damage_and_mixup(self):
        b = self.box
        m, data, trust = b.capture()
        other = dict(m, identity="different")
        for args in ((m, data[:-20], trust), (m, data, "0"*64), (other, data, trust),
                     (other, data, r.fingerprint(other))):
            with self.assertRaises(r.Blocked):
                b.restore(*args)
            self.assertFalse(b.stage.exists())
        with self.assertRaises(r.Blocked):
            r.crypt(b.home, data[:-32], b.password, True)
        b.password = b"wrong-password-for-synthetic-fixture"
        with self.assertRaises(r.Blocked):
            b.restore(m, data, trust)
        self.assertFalse(b.stage.exists())

    def test_capture_drift(self):
        b = self.box
        original = r.crypt

        def mutate(*args):
            b.sample.write_bytes(b"changed")
            return original(*args)

        with patch.object(r, "crypt", mutate), self.assertRaisesRegex(r.Blocked, "capture drift"):
            b.capture()
