"""F8 synthetic volume only. No mounts, devices, keys or external data."""
import errno
import io
import os
import shutil
import sys
import tracemalloc
import unittest
from unittest.mock import patch

import azazel_r3_backup_review as r


class Streaming(unittest.TestCase):
    def test_digest_bounded_reads(self):
        class Guard(io.BytesIO):
            def read(self, n=-1):
                if not 0 < n <= r.CHUNK:
                    raise AssertionError("unbounded read")
                return super().read(n)
        data = b"x" * (2 * r.CHUNK + 17)
        self.assertEqual(r.sha(Guard(data)), r.sha(data))

    def test_nonzero_after_output(self):
        with self.assertRaisesRegex(r.Blocked, "tar failed"):
            r._pump([sys.executable, "-c", "print('partial'); exit(2)"], io.BytesIO(), 100, 10)

    def test_short_write(self):
        class Short(io.BytesIO):
            def write(self, data):
                return len(data) - 1
        with self.assertRaisesRegex(r.Blocked, "short write"):
            r._pump([sys.executable, "-c", "print('data')"], Short(), 100, 10)

    def test_deadline(self):
        with self.assertRaisesRegex(r.Blocked, "timeout"):
            r._pump([sys.executable, "-c", "import time; time.sleep(5)"], io.BytesIO(), 1, 0)


@unittest.skipUnless(shutil.which("tar", path="/usr/bin:/bin"), "requires GNU tar")
class Pair(unittest.TestCase):
    def setUp(self):
        self.p = r.StreamPair()
        self.addCleanup(self.p.cleanup)
        self.ready = self.p.volume / "pair"

    def capture(self):
        return self.p.capture(budget=64 * 1024 * 1024)

    def test_large_both_sets_runtime_only(self):
        p = self.p
        (p.state.source / "secrets").mkdir()
        os.mkfifo(p.state.source / "secrets" / "excluded")
        for box in (p.runtime, p.state):
            with box.sample.open("wb") as out:
                for _ in range(17):
                    out.write(os.urandom(1024 * 1024))
        os.setxattr(p.runtime.sample, "user.r3", b"stream")
        with patch.object(r.Path, "read_bytes", side_effect=AssertionError("whole file")), \
                patch.object(r, "tool", side_effect=AssertionError("buffered tool")):
            manifest, trust = self.capture()
            for role in ("R", "S"):
                self.assertGreater(manifest["sets"][role]["size"], r.LIMIT)
            p.verify(manifest, trust)
            p.state.sample.write_bytes(b"newer audit state")
            p.restore_runtime(manifest, trust)
            self.assertEqual(r.inventory(p.runtime.stage), r.inventory(p.runtime.source,
                                                                       p.runtime.exclusions))
        self.assertFalse(p.state.stage.exists())
        self.assertEqual(p.state.sample.read_bytes(), b"newer audit state")

    def test_python_peak_below_payload(self):
        with self.p.runtime.sample.open("wb") as f:
            f.truncate(24 * 1024 * 1024)
        if tracemalloc.is_tracing():
            self.skipTest("requires exclusive tracemalloc")
        tracemalloc.start()
        try:
            bundle = self.capture()
            self.p.verify(*bundle)
            self.p.restore_runtime(*bundle)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 8 * 1024 * 1024)

    def test_combined_budget_includes_padding(self):
        m, _ = self.capture()
        total = sum(item["size"] for item in m["sets"].values())
        other = r.StreamPair()
        self.addCleanup(other.cleanup)
        with self.assertRaisesRegex(r.Blocked, "archive budget"):
            other.capture(budget=total - 1)
        self.assertEqual(list(other.volume.iterdir()), [])
        other.capture(budget=total)

    def test_second_write_fails(self):
        original = r._pump

        def fail(args, dest, *rest):
            if dest.name.endswith("S.tar"):
                dest.write(b"partial")
                raise OSError(errno.ENOSPC, "synthetic")
            return original(args, dest, *rest)

        with patch.object(r, "_pump", fail), self.assertRaisesRegex(r.Blocked, "write failed"):
            self.capture()
        self.assertEqual(list(self.p.volume.iterdir()), [])

    def test_drift_during_second_capture(self):
        original = r._pump

        def mutate(args, dest, *rest):
            if dest.name.endswith("S.tar"):
                self.p.runtime.sample.write_bytes(b"changed")
            return original(args, dest, *rest)

        with patch.object(r, "_pump", mutate), self.assertRaisesRegex(r.Blocked, "drift"):
            self.capture()
        self.assertEqual(list(self.p.volume.iterdir()), [])

    def test_damaged_state_blocks_runtime(self):
        bundle = self.capture()
        with (self.ready / "S.tar").open("r+b") as f:
            f.write(b"!")
        for action in (self.p.verify, self.p.restore_runtime):
            with self.assertRaisesRegex(r.Blocked, "integrity"):
                action(*bundle)
        self.assertFalse(self.p.runtime.stage.exists())

    def test_truncated_runtime(self):
        bundle = self.capture()
        (self.ready / "R.tar").write_bytes(b"short")
        with self.assertRaisesRegex(r.Blocked, "integrity"):
            self.p.restore_runtime(*bundle)
        self.assertFalse(self.p.runtime.stage.exists())

    def test_symlink_substitution(self):
        bundle = self.capture()
        path = self.ready / "S.tar"
        path.rename(self.p.volume / "other")
        path.symlink_to("../other")
        with self.assertRaisesRegex(r.Blocked, "archive type"):
            self.p.verify(*bundle)

    def test_manifest_and_role_binding(self):
        m, trusted = self.capture()
        with self.assertRaisesRegex(r.Blocked, "manifest"):
            self.p.verify(dict(m, identity="other"), trusted)
        del m["sets"]["S"]
        with self.assertRaisesRegex(r.Blocked, "roles"):
            self.p.verify(m, r.fingerprint(m))

    def test_no_overwrite(self):
        bundle = self.capture()
        with self.assertRaisesRegex(r.Blocked, "existing pair"):
            self.capture()
        self.p.runtime.stage.mkdir()
        with self.assertRaisesRegex(r.Blocked, "destination exists"):
            self.p.restore_runtime(*bundle)
        self.p.verify(*bundle)

    def test_restore_mismatch_unpublished(self):
        bundle = self.capture()
        with patch.object(r, "inventory", return_value={}):
            with self.assertRaisesRegex(r.Blocked, "restore drift"):
                self.p.restore_runtime(*bundle)
        self.assertFalse(self.p.runtime.stage.exists())

    def test_preflight_counts_without_file_reads(self):
        state = self.p.state
        (state.source / "secrets").mkdir()
        os.mkfifo(state.source / "secrets" / "ignored")
        with patch.object(r.Path, "open", side_effect=AssertionError("payload read")):
            report = self.p.preflight(budget=1024 * 1024)
        self.assertEqual(report["problems"], [])
        self.assertEqual(report["sets"]["S"]["members"], 3)
        self.assertEqual(report["sets"]["S"]["payload"], state.sample.stat().st_size)
        self.assertLessEqual(report["minimum"], sum(
            entry["size"] for entry in self.capture()[0]["sets"].values()))

    def test_space_shortage_before_tar(self):
        with patch.object(r.shutil, "disk_usage") as disk, patch.object(r, "_pump") as pump:
            disk.return_value.free = 0
            with self.assertRaisesRegex(r.Blocked, "available space"):
                self.capture()
            pump.assert_not_called()
        self.assertEqual(list(self.p.volume.iterdir()), [])

    def test_state_hardlink_before_runtime_tar(self):
        state = self.p.state
        os.link(state.sample, state.source / "alias")
        report = self.p.preflight(budget=1024 * 1024)
        self.assertEqual(report["sets"]["S"]["hardlinks"], 2)
        with patch.object(r, "_pump") as pump, self.assertRaisesRegex(r.Blocked, "S hardlinks"):
            self.capture()
        pump.assert_not_called()

    def test_state_count_before_runtime_tar(self):
        for i in range(r.MAX_MEMBERS - 3):
            (self.p.state.source / str(i)).touch()
        self.assertEqual(self.p.preflight(budget=2**26)["problems"], [])
        (self.p.state.source / "one-more").touch()
        with patch.object(r, "_pump") as pump, self.assertRaisesRegex(r.Blocked, "S members"):
            self.capture()
        pump.assert_not_called()

    def test_wait_timeout_cleanup(self):
        with self.assertRaisesRegex(r.Blocked, "capture timeout") as raised:
            r._pump([sys.executable, "-c", "import os,time; os.close(1); time.sleep(10)"],
                    io.BytesIO(), 100, 2)
        self.assertIsInstance(raised.exception.__cause__, r.subprocess.TimeoutExpired)

    def test_restore_timeout_then_retry(self):
        bundle = self.capture()
        before = set(self.p.runtime.root.iterdir())
        with patch.object(r.subprocess, "run", side_effect=r.subprocess.TimeoutExpired("tar", 2)):
            with self.assertRaisesRegex(r.Blocked, "restore timeout"):
                self.p.restore_runtime(*bundle)
        self.assertEqual(set(self.p.runtime.root.iterdir()), before)
        self.p.verify(*bundle)
        self.p.restore_runtime(*bundle)
        self.assertTrue(self.p.runtime.stage.exists())

    def test_io_errors_keep_cause(self):
        for method in ("write", "flush", "fileno"):
            with self.subTest(method=method):
                dest = io.BytesIO()
                with patch.object(dest, method, side_effect=OSError(errno.ENOSPC, "full")):
                    with self.assertRaisesRegex(r.Blocked, "write failed") as raised:
                        r._pump([sys.executable, "-c", "print('data')"], dest, 100, 10)
                    self.assertEqual(raised.exception.__cause__.errno, errno.ENOSPC)

    def test_fsync_error_cleanup_and_retry(self):
        with patch.object(r.os, "fsync", side_effect=OSError(errno.EIO, "synthetic")):
            with self.assertRaisesRegex(r.Blocked, "write failed") as raised:
                self.capture()
        self.assertEqual(raised.exception.__cause__.errno, errno.EIO)
        self.assertEqual(list(self.p.volume.iterdir()), [])
        self.p.verify(*self.capture())

    def test_depth_boundary_before_tar(self):
        path = self.p.state.source
        for _ in range(r.MAX_DEPTH):
            path = path / "d"
            path.mkdir()
        self.assertEqual(self.p.preflight(budget=2**26)["problems"], [])
        r.inventory(self.p.state.source)
        (path / "extra").touch()
        with patch.object(r, "_pump") as pump, self.assertRaisesRegex(r.Blocked, "depth"):
            self.capture()
        pump.assert_not_called()
        with self.assertRaisesRegex(r.Blocked, "depth"):
            r.inventory(self.p.state.source)

    def fresh_session(self, **kwargs):
        other = r.StreamPair(**kwargs)
        self.addCleanup(other.cleanup)
        shutil.copytree(self.ready, other.volume / "pair")
        return other

    def test_resume_without_original_session(self):
        m, trusted = self.capture()
        other = self.fresh_session()
        self.p.cleanup()
        self.assertNotEqual(other.identity, m["identity"])
        recovered = other.resume(trusted)
        self.assertEqual(recovered, (m, trusted))
        other.restore_runtime(*recovered)
        self.assertEqual(r.inventory(other.runtime.stage), m["sets"]["R"]["inventory"])
        self.assertFalse(other.state.stage.exists())

    def test_resume_requires_external_digest(self):
        _, trusted = self.capture()
        other = self.fresh_session()
        before = other.identity
        for bad in (None, "", "0" * 64, trusted + "0", "é" * 64):
            with self.subTest(bad=bad), self.assertRaises(r.Blocked):
                other.resume(bad)
        self.assertEqual(other.identity, before)
        self.assertFalse(other.runtime.stage.exists())

    def test_authenticate_before_parsing(self):
        _, trusted = self.capture()
        (self.ready / "manifest.json").write_bytes(b"{}")
        with patch.object(r.json, "loads", side_effect=AssertionError("parsed unverified input")):
            with self.assertRaisesRegex(r.Blocked, "integrity"):
                self.p.resume(trusted)

    def test_reject_duplicate_keys_and_noncanonical(self):
        self.capture()
        for raw in (b'{"a":1,"a":2}', b'{ }', b'{}', b'invalid'):
            (self.ready / "manifest.json").write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(r.Blocked):
                self.p.resume(r.sha(raw))

    def test_scope_binding_on_resume(self):
        _, trusted = self.capture()
        other = self.fresh_session(state_root="/mock/other")
        with self.assertRaisesRegex(r.Blocked, "logical roots"):
            other.resume(trusted)

    def test_corrupt_s_does_not_rebind(self):
        _, trusted = self.capture()
        other = self.fresh_session()
        before = other.identity
        (other.volume / "pair" / "S.tar").write_bytes(b"damaged")
        with self.assertRaisesRegex(r.Blocked, "archive integrity"):
            other.resume(trusted)
        self.assertEqual(other.identity, before)
        self.assertFalse(other.runtime.stage.exists())

    def test_manifest_size_before_read(self):
        _, trusted = self.capture()
        with patch.object(r, "MANIFEST_LIMIT", 16):
            with self.assertRaisesRegex(r.Blocked, "manifest size"):
                self.p.resume(trusted)

    def test_missing_extra_and_linked_manifest(self):
        _, trusted = self.capture()
        path = self.ready / "manifest.json"
        extra = self.ready / "extra"
        extra.touch()
        with self.assertRaisesRegex(r.Blocked, "pair contents"):
            self.p.resume(trusted)
        extra.unlink()
        path.rename(self.p.volume / "outside")
        with self.assertRaisesRegex(r.Blocked, "pair contents"):
            self.p.resume(trusted)
        path.symlink_to("../outside")
        with self.assertRaisesRegex(r.Blocked, "manifest type"):
            self.p.resume(trusted)

    def test_manifest_write_failure(self):
        fsync = r.os.fsync
        count = 0

        def fail_third(fd):
            nonlocal count
            count += 1
            if count == 3:
                raise OSError(errno.ENOSPC, "synthetic")
            fsync(fd)

        with patch.object(r.os, "fsync", fail_third), self.assertRaisesRegex(r.Blocked, "write failed"):
            self.capture()
        self.assertEqual(list(self.p.volume.iterdir()), [])

    def test_private_pair_modes(self):
        bundle = self.capture()
        for path in (self.ready, *self.ready.iterdir()):
            expected = 0o700 if path.is_dir() else 0o600
            self.assertEqual(path.stat().st_mode & 0o7777, expected)
            path.chmod(expected | 0o040)
            with self.subTest(path=path.name), self.assertRaisesRegex(r.Blocked, "permissions"):
                self.p.verify(*bundle)
            path.chmod(expected)
        self.p.verify(*bundle)

    def test_symlinked_volume(self):
        bundle = self.capture()
        source = self.p.volume
        moved = source.with_name("moved")
        source.rename(moved)
        source.symlink_to(moved.name)
        with self.assertRaisesRegex(r.Blocked, "pair directory"):
            self.p.restore_runtime(*bundle)
        self.assertFalse(self.p.runtime.stage.exists())

    def test_archive_fifo_rejected(self):
        bundle = self.capture()
        path = self.ready / "S.tar"
        path.unlink()
        os.mkfifo(path, 0o600)
        with self.assertRaisesRegex(r.Blocked, "archive type"):
            self.p.verify(*bundle)

    def test_hardlinked_archive(self):
        bundle = self.capture()
        os.link(self.ready / "R.tar", self.p.volume / "alias")
        with self.assertRaisesRegex(r.Blocked, "archive type"):
            self.p.verify(*bundle)

    def test_target_commit_binding(self):
        self.p.target_commit = "a" * 40
        m, trusted = self.capture()
        self.assertEqual(m["context"]["target"], "a" * 40)
        self.assertEqual(m["context"]["exclusions"], {"R": [], "S": ["secrets"]})
        wrong = self.fresh_session(target_commit="b" * 40)
        with self.assertRaisesRegex(r.Blocked, "target"):
            wrong.resume(trusted)
        other = self.fresh_session(target_commit="a" * 40)
        other.verify(*other.resume(trusted))

    def test_exclusion_drift(self):
        bundle = self.capture()
        self.p.state.exclusions = ()
        with self.assertRaisesRegex(r.Blocked, "scope drift"):
            self.p.verify(*bundle)

    def test_archive_substituted_at_open(self):
        bundle = self.capture()
        real_open = os.open
        path = self.ready / "S.tar"

        def substitute(name, flags, *args, **kwargs):
            if name == "S.tar":
                path.rename(self.p.volume / "saved")
                path.symlink_to("../saved")
            return real_open(name, flags, *args, **kwargs)

        with patch.object(os, "open", substitute), self.assertRaisesRegex(r.Blocked, "archive type"):
            self.p.restore_runtime(*bundle)
        self.assertFalse(self.p.runtime.stage.exists())

    def test_state_roots_never_runtime(self):
        for path in (*r.STATE_ROOTS, "/etc/azazel/config", "/var/lib/private/azazel",
                     "/var/lib/azazel/ledger", "/mock/state/child", "/mock"):
            with self.subTest(path=path), self.assertRaises(r.Blocked):
                r.StreamPair(runtime_root=path, state_root="/mock/state")

    def test_distinct_state_scopes(self):
        for root, exclusion in (("/etc/azazel", "commissioning"),
                                ("/var/lib/azazel", "secrets")):
            with self.subTest(root=root):
                p = r.StreamPair(runtime_root="/etc/azazel-edge", state_root=root)
                self.addCleanup(p.cleanup)
                (p.state.source / exclusion).mkdir()
                os.mkfifo(p.state.source / exclusion / "ignored")
                similar = exclusion + "-keep"
                (p.state.source / similar).touch()
                m, trusted = p.capture(budget=2**20)
                self.assertEqual(m["context"]["exclusions"]["S"], [exclusion])
                self.assertNotIn(exclusion, m["sets"]["S"]["inventory"])
                self.assertIn(similar, m["sets"]["S"]["inventory"])
                p.restore_runtime(m, trusted)
                self.assertFalse((p.runtime.stage / similar).exists())
                self.assertFalse(p.state.stage.exists())

    def test_mutated_root_cannot_reclassify_state(self):
        self.p.roots["R"] = "/var/lib/private/azazel/lure"
        with self.assertRaisesRegex(r.Blocked, "state overlap"):
            self.capture()
        self.assertEqual(list(self.p.volume.iterdir()), [])
