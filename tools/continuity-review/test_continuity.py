from dataclasses import replace
import unittest

from continuity import Evidence, ap_path, review

BASE = Evidence(fresh=True, verified_path=True, independent_management=True, plane_disjoint=True,
                separated=True, listening=True, edge_decision=True, audit_ready=True,
                contained=True, expires=10, absence_verified=True)
LIVE = replace(BASE, live_rule=True, owner_bound=True, absence_verified=False)


class Contract(unittest.TestCase):
    def test_01_management(self):
        self.assertEqual(review(replace(BASE, protected_path=True), 1), "protected")

    def test_02_repeated(self):
        for n in range(100):
            self.assertEqual(review(replace(BASE, protected_path=True), n), "protected")

    def test_03_untrusted(self):
        self.assertEqual(review(BASE, 1), "prerequisites_only")
        self.assertEqual(review(replace(BASE, edge_decision=False), 1), "hold")

    def test_04_concurrent(self):
        self.assertEqual(review(LIVE, 1), "observed_lease")
        self.assertEqual(review(replace(LIVE, plane_disjoint=False), 1), "edge_release_review")

    def test_05_stopped(self):
        self.assertEqual(review(replace(BASE, listening=False), 1), "hold")

    def test_06_crashed(self):
        self.assertEqual(review(replace(LIVE, separated=False, contained=False), 1), "containment_required")

    def test_07_expired(self):
        self.assertEqual(review(LIVE, 10), "edge_release_review")

    def test_08_manual(self):
        m = replace(LIVE, manual=True, approved=True)
        self.assertEqual(review(m, 2), "approval_required")
        self.assertEqual(review(replace(m, suppressed=True), 2), "edge_release_review")
        self.assertEqual(review(replace(BASE, suppressed=True), 2), "hold")

    def test_09_stale(self):
        self.assertEqual(review(replace(BASE, fresh=False), 2), "unknown")

    def test_10_orphan(self):
        self.assertEqual(review(replace(LIVE, boot_changed=True), 1), "orphan_review")
        self.assertEqual(review(replace(LIVE, owner_bound=False), 1), "orphan_review")

    def test_11_ap_contract(self):
        self.assertTrue(ap_path(*([True] * 7)))
        for i in range(7):
            stages = [True] * 7
            stages[i] = None
            self.assertFalse(ap_path(*stages))

    def test_12_console(self):
        self.assertEqual(review(replace(BASE, independent_management=False), 1), "console_required")

    def test_13_pin_failure(self):
        self.assertFalse(ap_path(True, True, True, True, True, False, True))

    def test_14_postcondition(self):
        r = replace(BASE, release_record=True, owner_bound=True)
        self.assertEqual(review(r, 10), "release_confirmed")
        self.assertEqual(review(replace(r, audit_ready=False), 10), "unverified")
        self.assertEqual(review(replace(r, absence_verified=False), 10), "unverified")

    def test_15_unknown(self):
        self.assertEqual(review(replace(BASE, listening=1), 0), "unknown")
        self.assertEqual(review(replace(LIVE, absence_verified=True), 0), "conflict")

    def test_16_exclusion_is_not_reachability(self):
        p = replace(BASE, protected_path=True, verified_path=ap_path(True, False))
        self.assertEqual(review(p, 1), "excluded_unverified")
        self.assertEqual(review(replace(p, verified_path=True, independent_management=False), 1),
                         "excluded_unverified")
