import unittest
from itertools import product

from health import Event as E, describe


class HealthTests(unittest.TestCase):
    def test_startup(self):
        for events, state in [
            ([], "starting"),
            ([E.WAN_CARRIER_LOST, E.WAN_RETURNED], "starting"),
            ([E.WAN_CARRIER_LOST, E.READY_OBSERVED], "ready_observed"),
            ([E.START_DENIED, E.READY_OBSERVED], "startup_failed"),
            ([E.WATCH_LOSS, E.READY_OBSERVED], "startup_failed"),
        ]:
            d = describe(events)
            self.assertEqual(d.observation, state)
            self.assertFalse(d.withdrawal_seen)
            self.assertEqual(d.guidance, "")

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
                self.assertEqual("役割を変更しない" in d.guidance,
                                 first is E.WAN_CARRIER_LOST)

    def test_ap_evidence_is_not_permission(self):
        for event, evidence in [
            (E.AP_WARNING, "warning_seen"),
            (E.AUTH_FAILED, "AUTH_FAILED"),
            (E.AUTH_SUCCEEDED, "AUTH_SUCCEEDED"),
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
