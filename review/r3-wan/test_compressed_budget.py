import unittest
from capacity import GIB
from compressed_budget import budget


class CompressedBudget(unittest.TestCase):
    def test_limits(self):
        for sets in range(3):
            plan = dict(usable=200*GIB, reserve=20*GIB,
                        closed=(156-28*sets)*GIB, post_sets=sets)
            self.assertEqual(budget(**plan), 0)
            plan["closed"] += 1
            self.assertEqual(budget(**plan), -1)

    def test_shared(self):
        plan = dict(usable=800*GIB, reserve=20*GIB, closed=100*GIB,
                    post_sets=2, scratch_on_mac=True, raw=210*GIB,
                    boot_copy=210*GIB)
        self.assertEqual(budget(**plan), 0)
        plan["usable"] -= 1
        self.assertEqual(budget(**plan), -1)
        plan["boot_copy"] -= 1
        with self.assertRaises(ValueError):
            budget(**plan)

    def test_unknown(self):
        base = dict(usable=200*GIB, reserve=20*GIB, closed=50*GIB, post_sets=1)
        for k, v in (("post_sets", 3), ("post_sets", True), ("closed", None),
                     ("reserve", 0), ("scratch_on_mac", True)):
            with self.assertRaises(ValueError):
                budget(**{**base, k: v})
