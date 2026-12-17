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
        for box, excluded in ((p.runtime, "commissioning"), (p.state, "secrets")):
            (box.source / excluded).mkdir()
            os.mkfifo(box.source / excluded / "excluded")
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

        with patch.object(r, "_pump", fail), self.assertRaises(OSError):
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
        path.rename(self.ready / "other")
        path.symlink_to("other")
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
        m, _ = self.capture()
        m["sets"]["R"]["inventory"] = {}
        with self.assertRaisesRegex(r.Blocked, "restore drift"):
            self.p.restore_runtime(m, r.fingerprint(m))
        self.assertFalse(self.p.runtime.stage.exists())
