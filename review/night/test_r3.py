import unittest
from dataclasses import replace
from r3 import CANDIDATE, NEW_EDGE, OLD_EDGE, Point, review

A = Point("pre_migration", CANDIDATE, OLD_EDGE, (80, 8080), True, True,
          7, 12, 3, 100, 50, "h50", True, True, 1000)
B = replace(A, stage="pre_restore", audit_seq=51, audit_head="h51",
            monotonic_clock=1100)
C = replace(B, stage="post_recovery", edge=NEW_EDGE, generation=8,
            approval_seq=13, security_epoch=4, time_floor=101,
            audit_seq=52, audit_head="h52", monotonic_clock=1200)


class R3(unittest.TestCase):
    def test_review(self):
        result = review([A, B, C])
        self.assertTrue(result["synthetic_only"])
        self.assertEqual(result["edge_after"], "0.2.4")

    def test_refusals(self):
        cases = [
            [A, C, B],
            [replace(A, commit="old"), B, C],
            [replace(A, synthetic=False), B, C],
            [replace(A, web_ports=(22, 80)), B, C],
            [replace(A, wan_denied=False), B, C],
            [A, replace(B, generation=6), C],
            [A, replace(B, prior_head_preserved=False), C],
            [A, B, replace(C, edge=OLD_EDGE)],
            [A, B, replace(C, audit_verified=False)],
            [A, B, replace(C, monotonic_clock=1099)],
        ]
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                review(rows)
