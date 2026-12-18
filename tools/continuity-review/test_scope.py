import unittest
from dataclasses import replace

from scope import Endpoint, Inventory, Proposal, Protocol, evaluate
from test_management_path import W, E, S, R

ADMIN = Endpoint(1, 10, Protocol.TCP, 22, W.protected)
PUBLIC = Endpoint(2, 11, Protocol.TCP, 22, W.affected)
INV = Inventory(E, 1, 45, True, True, (ADMIN,), (PUBLIC,))
PROPOSAL = Proposal(PUBLIC, ADMIN, R)


class ScopeTests(unittest.TestCase):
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
