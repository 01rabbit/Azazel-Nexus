from dataclasses import replace
import unittest

from lifecycle import Permit, Lease, Observation, Rollback, Trigger, edge_outcome, reconcile
from management_path import Epoch

E = Epoch(1, 2, 3, 4, 5)
L = Lease(E, 1, 2, 3, 5, 15)
A = Observation(E, L, 10, 14, True, True, True, True, True, True)
B = replace(A, sequence=12, at=16, present=False)
R = Rollback(L, E, Trigger.EXPIRY, 11, 15, True, True)


class Lifecycle(unittest.TestCase):
    def test_expiry(self):
        self.assertEqual(reconcile(L, A, R, B, 16), "verified_release")
        self.assertEqual(reconcile(L, A, None, B, 16), "absence_unattributed")
        self.assertEqual(reconcile(L, A, replace(R, at=14), B, 16), "early")
        self.assertEqual(reconcile(L, A, None, replace(B, present=True), 16), "past_due")

    def test_exposure_before_or_after(self):
        self.assertEqual(reconcile(L, replace(A, exposure_blocked=False), R, B, 16), "exposure_risk")
        self.assertEqual(reconcile(L, A, R, replace(B, exposure_blocked=False), 16), "exposure_risk")

    def test_owner_and_order(self):
        for field in ("owner", "resource", "task"):
            other = replace(L, **{field: 9})
            self.assertEqual(reconcile(L, A, replace(R, lease=other), B, 16), "record_conflict")
        for changes in (dict(sequence=10), dict(sequence=12), dict(at=17), dict(at=True)):
            self.assertEqual(reconcile(L, A, replace(R, **changes), B, 16), "record_conflict")

    def test_wrong_trigger(self):
        loss = replace(R, trigger=Trigger.TARGET_LOSS)
        self.assertEqual(reconcile(L, A, loss, B, 16), "cause_unverified")
        self.assertEqual(reconcile(L, replace(A, listener=False), loss, B, 16), "verified_release")
        self.assertEqual(reconcile(L, A, replace(R, trigger=Trigger.MANUAL), B, 16),
                         "approval_unverified")

    def test_restart_no_cross_boot_deadline(self):
        old = replace(L, epoch=replace(E, boot=8), started=400, due=500)
        a, b = replace(A, lease=old), replace(B, lease=old)
        self.assertEqual(reconcile(old, a, None, replace(b, present=True), 16), "orphan_review")
        self.assertEqual(reconcile(old, a, replace(R, lease=old), b, 16), "wrong_boot")
        self.assertEqual(reconcile(old, a, replace(R, lease=old, trigger=Trigger.REBOOT), b, 16),
                         "verified_release")

    def test_flow_and_audit(self):
        for field in ("connections_clear", "succeeded"):
            outcome = replace(R, **{field: False})
            self.assertEqual(reconcile(L, A, outcome, B, 16), "postcondition_failed")
        for field in ("verified", "audit"):
            self.assertEqual(reconcile(L, A, R, replace(B, **{field: False}), 16), "unverified")
        self.assertEqual(reconcile(L, A, R, B, 22), "stale")

    def test_scoped_manual_evidence(self):
        manual = replace(R, trigger=Trigger.MANUAL)
        permit = Permit(L, 12, 20, 9, True, True, True, 11, 3)
        self.assertEqual(reconcile(L, A, manual, B, 16, maintenance=permit), "verified_release")
        for changes in (dict(lease=replace(L, owner=123)), dict(expiry=16), dict(expiry=73),
                        dict(operator_approved=False), dict(challenge_verified=1),
                        dict(reapply_suppressed=False), dict(consumed_by=12), dict(audit_sequence=10)):
            self.assertEqual(reconcile(L, A, manual, B, 16, maintenance=replace(permit, **changes)),
                             "approval_unverified")

    def test_edge_expiry_clocks(self):
        def outcome(clock, r=R):
            return edge_outcome("lease_expired", clock, L, A, r, B, 16)
        self.assertEqual(outcome("monotonic"), "verified_release")
        self.assertEqual(outcome("wall", replace(R, at=14, trigger=Trigger.WALL)), "wall_attributed")
        self.assertEqual(outcome("wall"), "record_conflict")
        for clock in ("boot_invalid", "boot_unknown", "legacy"):
            self.assertEqual(outcome(clock), "orphan_review")
        self.assertEqual(outcome("boot_changed", replace(R, trigger=Trigger.REBOOT)), "wrong_boot")
        old = replace(L, epoch=replace(E, boot=7))
        self.assertEqual(edge_outcome("lease_expired", "boot_changed", old, replace(A, lease=old),
                                      replace(R, trigger=Trigger.REBOOT, lease=old),
                                      replace(B, lease=old), 16), "verified_release")
