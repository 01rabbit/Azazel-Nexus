from dataclasses import replace
import unittest

from continuity import Evidence
from management_path import Epoch, Sample, Step, Window, admission, assess

E = Epoch(1, 2, 3, 4, 5)
W = Window(E, 10, 45, True, True, True, True, frozenset({1, 2}), frozenset({3, 4}))
S = tuple(Sample(step, E, step.value, True) for step in Step if step is not Step.SSH) + tuple(
    Sample(Step.SSH, E, n, True, n, True, True) for n in (6, 7))
R = Evidence(binding=(1, 2, 3, 4, 5), fresh=True, independent_management=True, verified_path=True, plane_disjoint=True,
             separated=True, listening=True, edge_decision=True, contained=True,
             audit_ready=True, absence_verified=True, expires=44)


class ManagementTests(unittest.TestCase):
    def test_path_and_unrelated_candidate_coexist(self):
        self.assertEqual(admission(R, W, S), "prerequisites_only")
        self.assertEqual(admission(replace(R, protected_path=True), W, S), "protected")
        for field in ("verified_path", "independent_management", "plane_disjoint", "contained",
                      "audit_ready", "listening", "edge_decision"):
            self.assertNotEqual(admission(replace(R, **{field: False}), W, S), "prerequisites_only")

    def test_each_stage_and_each_epoch_component(self):
        for i in range(7):
            for field in vars(E):
                mismatch = replace(E, **{field: 99})
                for change in (dict(epoch=mismatch), dict(success=False), dict(success=1),
                               dict(at=True), dict(at=11), dict(step=None)):
                    bad = S[:i] + (replace(S[i], **change),) + S[i+1:]
                    self.assertNotEqual(admission(R, W, bad), "prerequisites_only")
            self.assertNotEqual(admission(R, W, S[:i] + S[i+1:]), "prerequisites_only")

    def test_pin_and_fresh_sessions(self):
        for change in (dict(connection=6), dict(connection=True), dict(pinned=False),
                       dict(public_key=False), dict(multiplexed=True), dict(at=6)):
            bad = S[:-1] + (replace(S[-1], **change),)
            self.assertNotEqual(assess(W, bad), "independent_sample")

    def test_failures_do_not_become_exemptions(self):
        for change in (dict(now=45), dict(expires=62), dict(now=True), dict(continuous=False),
                       dict(trusted_observer=False), dict(local_recovery=False), dict(signed_roles=False),
                       dict(affected=frozenset()), dict(protected=frozenset({3}))):
            w = replace(W, **change)
            self.assertNotEqual(admission(R, w, S), "prerequisites_only")
            self.assertNotEqual(admission(replace(R, protected_path=True), w, S), "protected")

    def test_renewal_and_loss(self):
        self.assertNotEqual(admission(replace(R, expires=46), W, S), "prerequisites_only")
        live = replace(R, live_rule=True, absence_verified=False, owner_bound=True)
        self.assertEqual(admission(live, W, S), "observed_lease")
        self.assertEqual(admission(live, replace(W, continuous=False), S), "edge_release_review")
        self.assertEqual(admission(replace(live, contained=False), W, ()), "containment_required")

    def test_decision_and_window_must_share_binding(self):
        for binding in ((), (True, 2, 3, 4, 5), (1, 2, 3, 4, 5, 6)):
            self.assertEqual(admission(replace(R, binding=binding), W, S), "unknown")
        for i in range(5):
            changed = list(R.binding)
            changed[i] = 100
            self.assertEqual(admission(replace(R, binding=tuple(changed)), W, S), "unknown")
