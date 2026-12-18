from dataclasses import replace
import unittest

from lifecycle import Permit, Trigger
from maintenance import Request, Snapshot, begin, closeout, inspect
from test_lifecycle import A, B, L, E, R

TASK = replace(L, due=80)
P = Permit(TASK, 10, 30, 9, True, True, True, 11)
REQ = Request(P, 3)
BASE = Snapshot(E, 12, 9, True, True, True, (1, 2))
CURRENT = replace(BASE, at=16, sequence=12, spent=(1, 2, 3))
SESSION = begin(BASE, REQ)
PRE = replace(A, lease=TASK)
EVENT = replace(R, lease=TASK, trigger=Trigger.MANUAL)
POST = replace(B, lease=TASK)


class MaintenanceTests(unittest.TestCase):
    def test_operator_and_scope(self):
        self.assertEqual(inspect(SESSION, TASK, CURRENT), "scoped_window")
        for change in (dict(owner=7), dict(resource=7), dict(task=7), dict(due=70)):
            self.assertEqual(inspect(SESSION, replace(TASK, **change), CURRENT), "other_resource")
        for change in (dict(issued=13), dict(expiry=71), dict(operator_approved=1),
                       dict(audit_sequence=8), dict(challenge_verified=False),
                       dict(reapply_suppressed=False)):
            self.assertIsNone(begin(BASE, replace(REQ, permit=replace(P, **change))))

    def test_no_replay(self):
        self.assertIsNone(begin(replace(BASE, spent=CURRENT.spent), REQ))
        self.assertIsNone(begin(BASE, replace(REQ, challenge=True)))
        for change in (dict(spent=(1, 2)), dict(spent=(2, 1, 3)), dict(sequence=9),
                       dict(epoch=replace(E, policy=8)), dict(at=11)):
            self.assertEqual(inspect(SESSION, TASK, replace(CURRENT, **change)), "reconcile")
        for change in (dict(clean=False), dict(verified=False), dict(contained=False),
                       dict(spent=(1, 2, 3, 3))):
            self.assertEqual(inspect(SESSION, TASK, replace(CURRENT, **change)), "unverified")

    def test_expiry_and_end(self):
        self.assertEqual(inspect(SESSION, TASK, replace(CURRENT, at=30)), "expired_recheck")
        self.assertEqual(closeout(SESSION, TASK, CURRENT, PRE, EVENT, POST), "manual_release_observed")
        for record in (replace(EVENT, succeeded=False), replace(EVENT, connections_clear=False),
                       replace(EVENT, sequence=99), replace(EVENT, trigger=Trigger.EXPIRY)):
            self.assertNotEqual(closeout(SESSION, TASK, CURRENT, PRE, record, POST),
                                "manual_release_observed")
        self.assertEqual(closeout(SESSION, TASK, CURRENT, PRE, EVENT, replace(POST, present=True)),
                         "postcondition_failed")
