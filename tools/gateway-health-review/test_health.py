import unittest
from itertools import product

from health import Event as E, describe


class HealthTests(unittest.TestCase):
    def test_startup(self):
        for events, state in [
            ([], "starting"),
            ([E.WAN_CARRIER_LOST, E.WAN_RETURNED], "starting"),
            ([E.WAN_CARRIER_LOST, E.READY_OBSERVED], "ready_observed"),
            ([E.START_DENIED, E.READY_OBSERVED], "commissioning_required"),
            ([E.WATCH_LOSS, E.READY_OBSERVED], "unavailable"),
        ]:
            d = describe(events)
            self.assertEqual(d.observation, state)
            self.assertFalse(d.withdrawal_seen)
            self.assertEqual(bool(d.guidance), bool(d.reason))

    def test_first_change_sticks_for_every_two_event_suffix(self):
        for first in (E.WAN_CARRIER_LOST, E.DEVICE_REMOVED, E.IDENTITY_CHANGED,
                      E.BRIDGE_LEFT, E.WATCH_LOSS):
            lost = first is E.WATCH_LOSS
            for tail in product(E, repeat=2):
                d = describe([E.READY_OBSERVED, first, *tail])
                self.assertTrue(d.withdrawal_seen)
                self.assertEqual(d.first_change, first.name)
                self.assertEqual(d.observation, "unavailable" if lost
                                 else "commissioning_required")
                self.assertEqual(d.reason, "observation_watch_unavailable" if lost
                                 else "observation_identity_changed")
                self.assertEqual(d.later_changes, frozenset(
                    x.name for x in tail if x in (E.WAN_CARRIER_LOST, E.WAN_RETURNED,
                    E.WATCH_LOSS, E.BRIDGE_LEFT, E.IDENTITY_CHANGED, E.DEVICE_REMOVED)))

    def test_ap_evidence_is_not_permission(self):
        for event, evidence in [
            (E.AP_WARNING, "warning_seen"),
            (E.AUTH_FAILED, "unknown"),
            (E.AUTH_SUCCEEDED, "unknown"),
            (E.LOG_GAP, "unknown"),
            (E.UNATTRIBUTED_WARNING, "unknown"),
            (E.OTHER_ROLE_WARNING, "unknown"),
        ]:
            for prefix in ([], [E.READY_OBSERVED]):
                d = describe(prefix + [event])
                self.assertEqual(d.observation, describe(prefix).observation)
                self.assertEqual(d.ap_evidence, evidence)
                self.assertFalse(d.recurrence_seen)
        self.assertEqual(describe([E.READY_OBSERVED]).ap_evidence, "unknown")

    def test_recurrence_and_gap(self):
        for signal in (E.AP_REPEAT_CONFIRMED, E.AP_SAME_ERROR_SUPPRESSED):
            d = describe([E.READY_OBSERVED, signal, signal, E.AUTH_SUCCEEDED])
            self.assertEqual(d.ap_evidence, "degradation_suspected")
            self.assertEqual(d.observation, "ready_observed")
            self.assertFalse(d.log_gap_seen)
            d = describe([signal, E.LOG_GAP])
            self.assertEqual(d.ap_evidence, "unknown")
            self.assertTrue(d.log_gap_seen and d.recurrence_seen)

    def test_concurrent(self):
        for pair in ((E.AP_REPEAT_CONFIRMED, E.WAN_CARRIER_LOST),
                     (E.WAN_CARRIER_LOST, E.AP_REPEAT_CONFIRMED)):
            d = describe([E.READY_OBSERVED, *pair, E.WAN_RETURNED])
            self.assertTrue(d.recurrence_seen and d.withdrawal_seen)

    def test_invalid(self):
        for events in (["raw"], [True], [None], [E.READY_OBSERVED, E.START_DENIED]):
            with self.assertRaises(ValueError) as exc:
                describe(events)
            self.assertNotIn("raw", str(exc.exception))

    def test_later_evidence(self):
        start = [E.READY_OBSERVED, E.WAN_CARRIER_LOST]
        removed = describe(start + [E.DEVICE_REMOVED])
        returned = describe(start + [E.WAN_RETURNED])
        self.assertNotEqual(removed, returned)
        self.assertNotIn("役割を変更しない", removed.guidance)
        self.assertIn("役割を変更しない", returned.guidance)
        self.assertEqual(returned.last_wan_sample, "WAN_RETURNED")
        self.assertTrue(returned.withdrawal_seen)
        with self.assertRaises(ValueError):
            describe(start + ["raw"])

    def test_start_denial(self):
        d = describe([E.WAN_CARRIER_LOST, E.START_DENIED, E.READY_OBSERVED])
        self.assertFalse(d.withdrawal_seen)
        self.assertEqual(d.reason, "observation_identity_changed")
        self.assertEqual(d.first_change, "WAN_CARRIER_LOST")
        self.assertIn("役割を変更しない", d.guidance)
        self.assertEqual(describe([E.WATCH_LOSS]).reason, "observation_watch_unavailable")

    def test_hardware_guidance(self):
        for item in (E.IDENTITY_CHANGED, E.BRIDGE_LEFT, E.DEVICE_REMOVED):
            for prefix in ([], [E.READY_OBSERVED], [E.WAN_CARRIER_LOST]):
                end = [E.START_DENIED] if item is E.BRIDGE_LEFT and E.READY_OBSERVED not in prefix else []
                d = describe(prefix + [item, *end, E.READY_OBSERVED])
                self.assertEqual(d.observation, "commissioning_required")
                self.assertIn("承認された役割確認", d.guidance)

    def test_auth_is_separate(self):
        for sample in (E.AUTH_SUCCEEDED, E.AUTH_FAILED):
            d = describe([E.AP_REPEAT_CONFIRMED, E.LOG_GAP, sample, E.AP_WARNING])
            self.assertTrue(d.recurrence_seen and d.log_gap_seen)
            self.assertEqual(d.ap_evidence, "unknown")
            self.assertEqual(d.last_auth_sample, sample.name)

    def test_bridge_settle(self):
        self.assertEqual(describe([E.BRIDGE_LEFT]).observation, "starting")
        d = describe([E.BRIDGE_LEFT, E.WAN_CARRIER_LOST, E.READY_OBSERVED])
        self.assertEqual(d.observation, "ready_observed")
        self.assertFalse(d.later_changes or d.first_change or d.guidance)
        d = describe([E.BRIDGE_LEFT, E.START_DENIED])
        self.assertEqual(d.first_change, "BRIDGE_LEFT")
        self.assertFalse(d.withdrawal_seen)
        self.assertEqual(d.observation, "commissioning_required")
        self.assertTrue(describe([E.READY_OBSERVED, E.BRIDGE_LEFT]).withdrawal_seen)

    def test_unspecified_denial(self):
        for prefix in ([], [E.WAN_CARRIER_LOST, E.WAN_RETURNED]):
            d = describe(prefix + [E.START_DENIED])
            self.assertIn("承認された役割確認", d.guidance)
            self.assertNotIn("役割を変更しない", d.guidance)

    def test_warning_after_gap(self):
        d = describe([E.LOG_GAP, E.AP_WARNING])
        self.assertTrue(d.warning_seen and d.log_gap_seen)
        self.assertEqual(d.ap_evidence, "unknown")
