import unittest
from dataclasses import replace
from r3 import CANDIDATE, NEW_EDGE, Point, review

OLD_EDGE = ("0.2.3", "sha256:" + "a" * 64)
A = Point("pre_migration", CANDIDATE, OLD_EDGE, "boot-old", (80, 8080), True, True,
          7, 12, 3, 100, 50, "h50", True, True, 1000)
B = replace(A, stage="pre_restore", audit_seq=51, audit_head="h51",
            monotonic_clock=1100)
C = replace(B, stage="post_recovery", edge=NEW_EDGE, boot="boot-new",
            generation=8, approval_seq=13, security_epoch=4, time_floor=101,
            audit_seq=52, audit_head="h52", monotonic_clock=100)


class R3(unittest.TestCase):
    def test_review_across_reboot(self):
        result = review([A, B, C], approved_old_edge=OLD_EDGE)
        self.assertTrue(result["synthetic_only"])
        self.assertEqual(result["edge_after"][0], "0.2.4")

    def test_same_boot_clock_rollback(self):
        with self.assertRaisesRegex(ValueError, "same-boot"):
            review([A, replace(B, monotonic_clock=999), C], approved_old_edge=OLD_EDGE)

    def test_refusals(self):
        cases = [
            ([A, C, B], OLD_EDGE),
            ([replace(A, commit="old"), B, C], OLD_EDGE),
            ([replace(A, synthetic=False), B, C], OLD_EDGE),
            ([replace(A, web_ports=(22, 80)), B, C], OLD_EDGE),
            ([replace(A, wan_denied=False), B, C], OLD_EDGE),
            ([A, replace(B, generation=6), C], OLD_EDGE),
            ([A, replace(B, prior_head_preserved=False), C], OLD_EDGE),
            ([A, B, replace(C, edge=OLD_EDGE)], OLD_EDGE),
            ([A, B, replace(C, audit_verified=False)], OLD_EDGE),
            ([A, B, C], ("0.2.3", "bad")),
            ([A, B, C], ("0.2.3", "sha256:" + "b" * 64)),
        ]
        for rows, approved in cases:
            with self.subTest(rows=rows, approved=approved), self.assertRaises(ValueError):
                review(rows, approved_old_edge=approved)
