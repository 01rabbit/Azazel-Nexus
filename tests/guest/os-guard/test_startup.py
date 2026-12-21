"""WG-B1: execute startup only, never change the host ruleset."""
import importlib.util
from pathlib import Path
from unittest import TestCase, mock
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parents[3] / "packaging/review/os-guard"
spec = importlib.util.spec_from_file_location("watch", HERE / "guard_watch.py")
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


class Ready(BaseException):
    pass


class Startup(TestCase):
    def setUp(self):
        self.messages = []
        def notify(data):
            self.messages.append(data)
            raise Ready
        for key, value in (("ROOT", HERE), ("notify", notify),
                           ("configured_roles", lambda: {"inside": "protected"})):
            patch = mock.patch.object(watch, key, value)
            patch.start()
            self.addCleanup(patch.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bridge = Path(tmp.name) / "br0"
        patch = mock.patch.object(watch, "Path", return_value=self.bridge)
        patch.start()
        self.addCleanup(patch.stop)

    def test_bridge_member_not_authorized(self):
        (self.bridge / "brif" / "outside").mkdir(parents=True)
        with mock.patch.object(watch, "nft") as nft, self.assertRaises(ValueError):
            watch.main()
        nft.assert_not_called()
        self.assertEqual(self.messages, [])

    def test_incomplete_bridge_is_not_treated_as_empty(self):
        self.bridge.mkdir()
        with mock.patch.object(watch, "nft") as nft, self.assertRaises(OSError):
            watch.main()
        nft.assert_not_called()
        self.assertEqual(self.messages, [])

    def test_install_failure_does_not_retry_or_notify(self):
        with mock.patch.object(watch, "nft", side_effect=subprocess.CalledProcessError(
                1, "fixture")) as nft, self.assertRaises(subprocess.CalledProcessError):
            watch.main()
        self.assertEqual(nft.call_count, 1)
        self.assertEqual(self.messages, [])

    def test_no_ready_if_readback_times_out(self):
        with mock.patch.object(watch, "nft", side_effect=[b"", subprocess.TimeoutExpired(
                "fixture", 2)]) as nft, self.assertRaises(subprocess.TimeoutExpired):
            watch.main()
        self.assertEqual(nft.call_count, 2)
        self.assertEqual(self.messages, [])

    def test_no_ready_before_readback(self):
        (self.bridge / "brif" / "inside").mkdir(parents=True)
        with mock.patch.object(watch, "nft", side_effect=[b"", b"policy"]) as nft, self.assertRaises(Ready):
            watch.main()
        self.assertEqual(nft.call_count, 2)
        self.assertEqual(self.messages, [b"READY=1"])


    def test_empty_readback_is_not_ready(self):
        with mock.patch.object(watch, "nft", side_effect=[b"", b" "]), self.assertRaises(ValueError):
            watch.main()
        self.assertEqual(self.messages, [])

    def test_topology_changes_before_notify(self):
        def change(*args, **kwargs):
            (self.bridge / "brif" / "outside").mkdir(parents=True, exist_ok=True)
            return b"policy"
        with mock.patch.object(watch, "nft", side_effect=change), self.assertRaises(ValueError):
            watch.main()
        self.assertEqual(self.messages, [])

    def test_slow_cold_transaction_and_unchanged_runtime_bound(self):
        run = subprocess.run
        def synthetic(args, **kwargs):
            if args[1] == "-f":
                return run([sys.executable, "-IB", "-c", "import time; time.sleep(2.4)"], **kwargs)
            return subprocess.CompletedProcess(args, 0, stdout=b"policy")
        with mock.patch.object(subprocess, "run", side_effect=synthetic) as child:
            with self.assertRaises(subprocess.TimeoutExpired):
                watch.install()
            with self.assertRaises(Ready):
                watch.main()
            watch.nft("list", "tables")
        self.assertEqual([call.kwargs["timeout"] for call in child.call_args_list], [2, 8, 8, 2])
        self.assertEqual(self.messages, [b"READY=1"])

    def test_install_timeout_no_retry(self):
        with mock.patch.object(watch, "nft", side_effect=subprocess.TimeoutExpired(
                "fixture", 8)) as nft, self.assertRaises(subprocess.TimeoutExpired):
            watch.main()
        nft.assert_called_once()
        self.assertEqual(self.messages, [])

    def test_late_bridge_is_read_before_install(self):
        self.bridge.mkdir()
        def publish(delay):
            self.assertFalse(self.messages)
            (self.bridge / "brif" / "inside").mkdir(parents=True)
        with mock.patch.object(watch.time, "sleep", side_effect=publish) as wait, \
                mock.patch.object(watch, "nft", side_effect=[b"", b"policy"]) as nft, \
                self.assertRaises(Ready):
            watch.main()
        wait.assert_called_once()
        self.assertEqual(nft.call_count, 2)
        self.assertEqual(self.messages, [b"READY=1"])

    def test_observed_bridge_disappears(self):
        members = self.bridge / "brif"
        members.mkdir(parents=True)
        def remove(*args, **kwargs):
            if self.bridge.exists():
                members.rmdir()
                self.bridge.rmdir()
            return b"policy"
        with mock.patch.object(watch, "nft", side_effect=remove), self.assertRaises(FileNotFoundError):
            watch.main()
        self.assertFalse(self.messages)

    def test_no_wait_for_unknown_member_or_runtime(self):
        unknown = self.bridge / "brif" / "outside"
        unknown.mkdir(parents=True)
        with mock.patch.object(watch.time, "sleep") as wait:
            with self.assertRaises(ValueError):
                watch.startup_topology({})
            unknown.rmdir()
            unknown.parent.rmdir()
            with self.assertRaises(FileNotFoundError):
                watch.topology({})
            wait.assert_not_called()


if __name__ == "__main__":
    import unittest
    unittest.main(verbosity=2)
