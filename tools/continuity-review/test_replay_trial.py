from dataclasses import replace
import unittest

from lifecycle import Lease, Observation, Rollback, Trigger
from replay_trial import replay
from test_scope import E, INV, KEY, PROPOSAL, PUBLIC, W, S

L = Lease(E, PUBLIC.service, 90, 91, W.now, PROPOSAL.evidence.expires, KEY)
FIRST = Observation(E, L, 10, 10, True, True, True, True, True, True)
LOSS = replace(FIRST, sequence=11, at=25, listener=False)
FINAL = replace(FIRST, sequence=13, at=45, present=False)
EXPIRED = Rollback(L, E, Trigger.EXPIRY, 12, 44, True, True)


def run(points=(FIRST, LOSS, FINAL), record=EXPIRED, samples=S, lease=L, **kwargs):
    return replay(INV, PUBLIC, W, samples, PROPOSAL, lease, points, record, 45,
                  source_trigger="lease_expired", clock="monotonic", **kwargs)


class ReplayTests(unittest.TestCase):
    def test_successful_expiry_does_not_erase_interruption(self):
        result = run()
        self.assertEqual((result.incident, result.release), ("target_loss", "verified_release"))
        self.assertEqual(run((FIRST, FINAL)).incident, "none_observed")

    def test_no_release_inferred_from_absence(self):
        self.assertEqual(run(record=None).release, "absence_unattributed")
        self.assertEqual(run(record=replace(EXPIRED, connections_clear=False)).release,
                         "postcondition_failed")
        self.assertEqual(run((FIRST, LOSS, replace(FINAL, present=True))).release, "postcondition_failed")

    def test_failures_before_and_during(self):
        for i in range(len(S)):
            failure = S[:i] + (replace(S[i], success=False),) + S[i+1:]
            self.assertEqual(run(samples=failure).release, "unverified")
        for field in ("audit", "verified", "exposure_blocked"):
            self.assertEqual(run((FIRST, replace(LOSS, **{field: False}), FINAL)).release, "unverified")
        self.assertEqual(run((FIRST, replace(LOSS, present=False), replace(FINAL, present=True))).incident,
                         "reappeared")
        self.assertEqual(run((LOSS, FIRST, FINAL)).incident, "order_conflict")
        self.assertEqual(run(lease=replace(L, scope=())).incident, "wrong_lease")

    def test_concurrent_recovery_is_not_a_new_approval(self):
        restored = replace(FIRST, at=42, sequence=12)
        end = replace(FINAL, sequence=14)
        result = run((FIRST, LOSS, restored, end), replace(EXPIRED, sequence=13))
        self.assertEqual(result.incident, "target_loss")
        self.assertEqual(result.release, "verified_release")
