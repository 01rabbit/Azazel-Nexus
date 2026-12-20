import unittest
from dataclasses import replace
from r5 import CANDIDATE, Span, tally

A = Span(CANDIDATE, "a", 100, 60100, 60000, 7, 9, False,
         True, True, True, True, True, True, False)
B = replace(A, boot="b", start=62000, end=122001, elapsed=60000,
            first_seq=10, last_seq=10, planned_renewal=True)
C = replace(B, boot="c", start=130000, end=182800, elapsed=52800,
            first_seq=11, last_seq=12)


class R5(unittest.TestCase):
    def test_accounting_and_boundaries(self):
        two = tally([A, B])
        self.assertEqual((two.credited_seconds, two.remaining_seconds), (120000, 52800))
        self.assertFalse(two.renewal_complete)
        done = tally([A, B, C])
        self.assertEqual((done.credited_seconds, done.remaining_seconds), (172800, 0))
        self.assertEqual(done.planned_renewals, 2)
        self.assertTrue(done.renewal_complete)
        self.assertEqual(done.excluded_gap_seconds, 9899)

    def test_conservative_clock_credit(self):
        slow_wall = replace(A, end=60095, elapsed=60000)
        fast_elapsed = replace(A, end=60100, elapsed=60005)
        self.assertEqual(tally([slow_wall]).credited_seconds, 59995)
        self.assertEqual(tally([fast_elapsed]).credited_seconds, 60000)

    def test_anomalies(self):
        changes = (
            dict(commit="old"), dict(boot="a"), dict(first_seq=9),
            dict(first_seq=5000), dict(start=60000), dict(last_seq=8),
            dict(elapsed=True), dict(planned_renewal=False),
            dict(wifi_fault=True), dict(gateway_ready=1),
            dict(end=122100), dict(wifi_fault=None),
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                tally([A, replace(B, **change)])
        for key in ("same_grants", "services_healthy", "gateway_ready",
                    "chain_valid", "audit_continues", "uninterrupted"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                tally([A, replace(B, **{key: False})])

    def test_history_shape(self):
        self.assertFalse(tally([replace(A, end=172900, elapsed=172800)]).renewal_complete)
        for rows in ([], [B], [A, B, C, replace(C, boot="d", start=190000,
                     end=242800, first_seq=13, last_seq=14)]):
            with self.assertRaises(ValueError):
                tally(rows)
