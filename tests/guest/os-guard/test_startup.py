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


# Recorded isolated Debian numeric nft output, interface renamed for this fixture.
RULES = b'''table bridge azazel_admission {
	chain ingress {
		type filter hook prerouting priority -310; policy accept;
		meta ibrname "br0" iifname "inside" accept
		meta ibrname "br0" counter drop
	}
}
table inet azazel_management_static {
	chain pre {
		type filter hook prerouting priority -110; policy accept;
		iifname { "lo", "br0" } return
		meta l4proto 6 ct direction 1 ct state 0x2 return
		tcp dport { 22, 8443, 12222 } counter drop
	}

	chain local {
		type filter hook input priority -30; policy accept;
		iifname { "lo", "br0" } return
		meta l4proto 6 ct direction 1 ct state 0x2 return
		ct direction 0 ct state { 0x2, 0x8 } ct status 0x20 ct original proto-dst { 80, 8080 } tcp dport 18080 return
		meta l4proto 6 counter drop
	}
}
table inet azazel_management_boundary {
	chain local_tcp {
		type filter hook input priority -20; policy accept;
		iifname "lo" return
		iifname "br0" return
		meta l4proto 6 ct direction 1 ct state 0x2 return
		meta l4proto 6 counter drop
	}
}
table inet azazel_management_mirror {
	chain local_tcp {
		type filter hook input priority -20; policy accept;
		iifname "lo" return
		iifname "br0" return
		meta l4proto 6 ct direction 1 ct state 0x2 return
		meta l4proto 6 counter drop
	}
}
'''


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

    def test_bad_template_never_reaches_nft(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "static.nft").write_bytes((HERE / "static.nft").read_bytes())
            (root / "hold.nft").write_bytes(b"invalid syntax for fault injection\n")
            with mock.patch.object(watch, "ROOT", root), mock.patch.object(watch, "nft") as nft:
                with self.assertRaisesRegex(ValueError, "unexpected guard source"):
                    watch.install({"inside": "protected"})
                nft.assert_not_called()

    def test_dynamic_asymmetry(self):
        bad = RULES.replace(b'chain local_tcp {', b'chain local_tcp {\n\t\tinvalid', 1)
        with mock.patch.object(watch,'nft',return_value=bad), self.assertRaisesRegex(ValueError,'asymmetric'):
            watch.verify({'inside':'protected'},full=False)

    def test_dynamic_symmetric(self):
        with mock.patch.object(watch,'nft',return_value=RULES):
            self.assertTrue(watch.verify({'inside':'protected'},full=False))

    def test_static_drift_plus_missing_mirror(self):
        bad = RULES.split(b'table inet azazel_management_mirror')[0].replace(b'priority -110', b'priority -101')
        with mock.patch.object(watch,'nft',return_value=bad), self.assertRaisesRegex(ValueError,'guard mismatch'):
            watch.verify({'inside':'protected'},full=False)

    def test_missing_mirror_recovery(self):
        self.runtime_loss(RULES)

    def test_failure_to_recover(self):
        self.runtime_loss(b'')

    def runtime_loss(self, after):
        lost = RULES.split(b'table inet azazel_management_mirror')[0]
        def notify(data):
            self.messages.append(data)
            if data == b'WATCHDOG=1':raise Ready
        with mock.patch.object(watch,'notify',side_effect=notify), mock.patch.object(watch.time,'sleep'), \
                mock.patch.object(watch,'nft',side_effect=[b'',RULES,lost,lost,b'',after,b'']) as nft, \
                self.assertRaises(Ready if after else ValueError):
            watch.main()
        self.assertEqual(self.messages,[b'READY=1']+([b'WATCHDOG=1'] if after else []))
        if not after:self.assertTrue(nft.call_args.kwargs['data'].startswith(watch.admission({})))

    def test_inventory_keys(self):
        for name in ('lo','br0','bad name','a'*16):
            self.assertFalse(watch.role_check([],{name:'protected'}))
        with self.assertRaises(ValueError):watch.unique([('inside','protected'),('inside','wan')])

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
        with mock.patch.object(watch, "nft", side_effect=[b"", RULES]) as nft, self.assertRaises(Ready):
            watch.main()
        self.assertEqual(nft.call_count, 2)
        self.assertEqual(self.messages, [b"READY=1"])


    def test_wrong_readback_never_notifies(self):
        for bad in (b"policy", RULES.replace(b'"inside"', b'"outside"'),
                    RULES.replace(b'counter drop', b'counter accept')):
            with self.subTest(sample=len(bad)), mock.patch.object(watch, "nft", side_effect=[b"", bad]), self.assertRaises(ValueError):
                watch.main()
            self.assertEqual(self.messages, [])

    def test_empty_readback_is_not_ready(self):
        with mock.patch.object(watch, "nft", side_effect=[b"", b" "]), self.assertRaises(ValueError):
            watch.main()
        self.assertEqual(self.messages, [])

    def test_topology_changes_before_notify(self):
        def change(*args, **kwargs):
            (self.bridge / "brif" / "outside").mkdir(parents=True, exist_ok=True)
            return RULES
        with mock.patch.object(watch, "nft", side_effect=change), self.assertRaises(ValueError):
            watch.main()
        self.assertEqual(self.messages, [])

    def test_slow_cold_transaction_and_unchanged_runtime_bound(self):
        run = subprocess.run
        def synthetic(args, **kwargs):
            if args[1] == "-f":
                return run([sys.executable, "-IB", "-c", "import time; time.sleep(2.4)"], **kwargs)
            return subprocess.CompletedProcess(args, 0, stdout=RULES)
        with mock.patch.object(subprocess, "run", side_effect=synthetic) as child:
            with self.assertRaises(subprocess.TimeoutExpired):
                watch.install({"inside": "protected"})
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
                mock.patch.object(watch, "nft", side_effect=[b"", RULES]) as nft, \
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
            return RULES
        with mock.patch.object(watch, "nft", side_effect=remove), self.assertRaises(FileNotFoundError):
            watch.main()
        self.assertFalse(self.messages)

    def test_running_bridge_loss_closes_without_retry(self):
        members = self.bridge / "brif"
        members.mkdir(parents=True)
        def tick(delay):
            self.assertEqual(delay, 0.5)
            members.rmdir()
            self.bridge.rmdir()
        with mock.patch.object(watch, "notify", side_effect=self.messages.append), \
                mock.patch.object(watch.time, "sleep", side_effect=tick) as wait, \
                mock.patch.object(watch, "nft", side_effect=[b"", RULES, b""]) as nft, \
                self.assertRaises(FileNotFoundError):
            watch.main()
        wait.assert_called_once_with(0.5)
        self.assertEqual(self.messages, [b"READY=1"])
        self.assertEqual(nft.call_count, 3)
        self.assertTrue(nft.call_args.kwargs["data"].startswith(watch.admission({})))

    def test_changed_inventory_before_ready(self):
        with mock.patch.object(watch, "configured_roles", side_effect=[{"inside":"protected"}, {}]), \
                mock.patch.object(watch, "nft", side_effect=[b"", RULES]), \
                self.assertRaisesRegex(ValueError, "inventory changed"):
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