import unittest
from dataclasses import replace
from r5 import CANDIDATE, Span, tally

A = Span(CANDIDATE, "a", 100, 60100, 60000, 7, 9, False,
         True, True, True, True, True, True, False)
B = replace(A, boot="b", start=62000, end=122000, first_seq=9,
            last_seq=10, planned_renewal=True)
C = replace(B, boot="c", start=130000, end=182800, elapsed=52800, first_seq=10)


class R5(unittest.TestCase):
    def test_gaps_excluded(self):
        self.assertEqual(tally([A, B]), (120000, 52800))
        self.assertEqual(tally([A, B, C]), (172800, 0))
        self.assertEqual(tally([A, B, replace(C, elapsed=52799, end=182799)]),
                         (172799, 1))

    def test_bad_evidence(self):
        for change in (dict(commit="old"), dict(boot="a"), dict(first_seq=8),
                       dict(start=60000, end=120000), dict(last_seq=8),
                       dict(elapsed=True), dict(planned_renewal=False),
                       dict(wifi_fault=True), dict(gateway_ready=1),
                       dict(elapsed=60001), dict(wifi_fault=None)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                tally([A, replace(B, **change)])
        for key in ("same_grants", "services_healthy", "gateway_ready",
                    "chain_valid", "audit_continues", "uninterrupted"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                tally([A, replace(B, **{key: False})])

    def test_invalid_history(self):
        for rows in ([], [B], [A, B, C, replace(C, boot="d", start=190000, end=242800)]):
            with self.assertRaises(ValueError):
                tally(rows)
