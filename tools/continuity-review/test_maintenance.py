from dataclasses import replace
import unittest

from lifecycle import Permit, Trigger
from maintenance import Request, Snapshot, begin, closeout, inspect
from test_lifecycle import A, B, L, E, R

TASK = replace(L, due=80)
P = Permit(TASK, 10, 30, 9, True, True, True, 11, 3)
REQ = Request(P, 3)
BASE = Snapshot(E, 12, 9, True, True, True)
CURRENT = replace(BASE, at=16, sequence=12, spent=(P,))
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
        for change in (dict(spent=()), dict(spent=(replace(P, challenge=4),)),
                       dict(epoch=replace(E, policy=8)), dict(at=11)):
            self.assertEqual(inspect(SESSION, TASK, replace(CURRENT, **change)), "reconcile")
        for change in (dict(clean=False), dict(verified=False), dict(contained=False),
                       dict(spent=(P, P)), dict(sequence=9), dict(spent=(3,))):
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

    def test_challenge_cannot_be_shared(self):
        second = replace(TASK, resource=2, task=4)
        p2 = replace(P, lease=second, consumed_by=13)
        other = begin(BASE, Request(p2, 3))
        current = replace(CURRENT, sequence=14)
        self.assertEqual(inspect(SESSION, TASK, current), "scoped_window")
        self.assertEqual(inspect(other, second, current), "reconcile")
        self.assertEqual(closeout(other, second, current, replace(PRE, lease=second, sequence=12),
                                  replace(EVENT, lease=second, sequence=13),
                                  replace(POST, lease=second, sequence=14)), "reconcile")
        self.assertIsNone(begin(BASE, Request(P, 4)))
        for bad in (p2, replace(p2, challenge=4), replace(P, challenge=True),
                    replace(p2, audit_sequence=11, challenge=4)):
            self.assertEqual(inspect(SESSION, TASK, replace(current, spent=(P, bad))), "unverified")
