import unittest
from dataclasses import replace

from scope import Endpoint, Inventory, Proposal, Protocol, binding, evaluate
from test_management_path import W, E, S, R

ADMIN = Endpoint(1, 10, Protocol.TCP, 22, W.protected)
PUBLIC = Endpoint(2, 11, Protocol.TCP, 22, W.affected)
INV = Inventory(E, 1, 45, True, True, (ADMIN,), (PUBLIC,))
KEY = binding(ADMIN, PUBLIC)
W = replace(W, scope=KEY)
S = tuple(replace(s, scope=KEY) for s in S)
R = replace(R, scope=KEY)
PROPOSAL = Proposal(PUBLIC, ADMIN, R)


class ScopeTests(unittest.TestCase):
    def test_partial_checks_cannot_report_scoped_candidate(self):
        from continuity import review
        from management_path import admission

        for scope in (KEY, (), KEY[::-1]):
            evidence = replace(R, scope=scope)
            self.assertEqual(review(evidence, W.now), "prerequisites_only")
            self.assertEqual(admission(evidence, W, S), "prerequisites_only")
            result = evaluate(INV, PUBLIC, W, S, replace(PROPOSAL, evidence=evidence))
            self.assertEqual(result, "candidate_only" if scope == KEY else "scope_mismatch")

    def test_same_port_independent_roles(self):
        self.assertEqual(evaluate(INV, PUBLIC, W, S, PROPOSAL), "candidate_only")
        self.assertEqual(evaluate(INV, ADMIN, W, S, PROPOSAL), "management_excluded")
        self.assertEqual(evaluate(INV, PUBLIC, W, S, replace(PROPOSAL, target=ADMIN)), "scope_mismatch")

    def test_unknowns_cannot_narrow_a_protected_set(self):
        for changes in (dict(management=()), dict(defense=()), dict(complete=False),
                        dict(authenticated=1), dict(epoch=replace(E, endpoint=99)),
                        dict(observed=11), dict(expires=44), dict(expires=62),
                        dict(management=(ADMIN, ADMIN)), dict(defense=(PUBLIC, ADMIN))):
            self.assertNotEqual(evaluate(replace(INV, **changes), PUBLIC, W, S, PROPOSAL), "candidate_only")

    def test_shared_resources(self):
        for changes in (dict(service=10), dict(ingress=1), dict(dependencies=frozenset({1, 4})),
                        dict(port=True), dict(protocol="tcp"), dict(port=65536)):
            target = replace(PUBLIC, **changes)
            self.assertNotEqual(evaluate(replace(INV, defense=(target,)), target, W, S,
                                         replace(PROPOSAL, target=target)), "candidate_only")

    def test_hidden_reliance_on_another_endpoint(self):
        another = Endpoint(3, 12, Protocol.UDP, 443, frozenset({4}))
        inv = replace(INV, management=(ADMIN, another))
        self.assertEqual(evaluate(inv, PUBLIC, W, S, PROPOSAL), "common_failure_domain")

    def test_no_scope_without_path_and_containment(self):
        self.assertNotEqual(evaluate(INV, PUBLIC, W, (), PROPOSAL), "candidate_only")
        for changes in (dict(contained=False), dict(live_rule=True), dict(protected_path=True),
                        dict(suppressed=True), dict(edge_decision=False)):
            proposal = replace(PROPOSAL, evidence=replace(R, **changes))
            self.assertNotEqual(evaluate(INV, PUBLIC, W, S, proposal), "candidate_only")

    def test_cannot_move_evidence_between_services(self):
        other = Endpoint(5, 13, Protocol.UDP, 5353, W.affected)
        inv = replace(INV, defense=(PUBLIC, other))
        self.assertEqual(evaluate(inv, PUBLIC, W, S, PROPOSAL), "candidate_only")
        self.assertEqual(evaluate(inv, other, W, S, replace(PROPOSAL, target=other)), "scope_mismatch")
        bad = binding(ADMIN, other)
        for key in (bad, (), (True,) + KEY[1:]):
            self.assertEqual(evaluate(inv, PUBLIC, replace(W, scope=key), S, PROPOSAL), "scope_mismatch")
            moved = replace(PROPOSAL, evidence=replace(R, scope=key))
            self.assertEqual(evaluate(inv, PUBLIC, W, S, moved), "scope_mismatch")
            for i in range(len(S)):
                mixed = S[:i] + (replace(S[i], scope=key),) + S[i+1:]
                self.assertEqual(evaluate(inv, PUBLIC, W, mixed, PROPOSAL), "scope_mismatch")

    def test_each_veto_survives_scoped_promotion(self):
        # A fresh inventory and a good path cannot erase a separate veto.
        from itertools import combinations

        required = ("fresh", "independent_management", "verified_path", "plane_disjoint",
                    "separated", "listening", "edge_decision", "contained", "audit_ready",
                    "absence_verified")
        forbidden = ("protected_path", "live_rule", "boot_changed", "manual",
                     "suppressed", "release_record")
        for size in (0, 1, 2):
            for changes in combinations(required + forbidden, size):
                with self.subTest(changes=changes):
                    evidence = replace(R, **{k: k in forbidden for k in changes})
                    proposal = replace(PROPOSAL, evidence=evidence)
                    status = evaluate(INV, PUBLIC, W, S, proposal)
                    self.assertEqual(status == "candidate_only", not changes)
                    self.assertNotEqual(status, "prerequisites_only")

    def test_epoch_substitution_never_promotes(self):
        for i in range(len(R.binding)):
            for bad in (0, True, R.binding[i] + 1):
                with self.subTest(component=i, value=bad):
                    changed = R.binding[:i] + (bad,) + R.binding[i + 1:]
                    proposal = replace(PROPOSAL, evidence=replace(R, binding=changed))
                    self.assertEqual(evaluate(INV, PUBLIC, W, S, proposal), "unknown")

    def test_reconciliation_and_exclusion_reasons_are_preserved(self):
        for value in (True, None, 0):
            for field, expected in (("live_rule", "reconcile_first"),
                                    ("protected_path", "management_excluded")):
                with self.subTest(field=field, value=value):
                    proposal = replace(PROPOSAL, evidence=replace(R, **{field: value}))
                    self.assertEqual(evaluate(INV, PUBLIC, W, S, proposal), expected)
        both = replace(PROPOSAL, evidence=replace(R, live_rule=True, protected_path=True))
        self.assertEqual(evaluate(INV, PUBLIC, W, S, both), "reconcile_first")

    def test_no_evidence(self):
        self.assertEqual(evaluate(INV, PUBLIC, W, S, replace(PROPOSAL, evidence=None)), "unknown")
