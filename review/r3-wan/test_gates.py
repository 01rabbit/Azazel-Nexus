import unittest
from gates import CANDIDATE, PRE, POST, review


class Evidence(unittest.TestCase):
    def test_missing_and_false(self):
        for boot in (False, True):
            keys = PRE | POST if boot else PRE
            def run(e):
                return review(CANDIDATE, 0, 18 if boot else 0, e, booted=boot)
            run(dict.fromkeys(keys, True))
            for k in keys:
                with self.subTest(key=k):
                    for value in (False, 1, None, "yes"):
                        with self.assertRaises(ValueError):
                            run(dict.fromkeys(keys, True) | {k: value})
                    with self.assertRaises(ValueError):
                        run(dict.fromkeys(keys - {k}, True))

    def test_partial_or_stale(self):
        evidence = dict.fromkeys(PRE, True)
        review(CANDIDATE, 18, 18, evidence)
        for count in range(1, 18):
            with self.assertRaises(ValueError):
                review(CANDIDATE, count, count, evidence)
        for args in [("old", 0, 0), (CANDIDATE, 18, 0), (CANDIDATE, False, 0)]:
            with self.assertRaises(ValueError):
                review(*args, evidence)
