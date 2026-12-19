import unittest
from unittest.mock import patch

import upgrade_review as review


class StopConditions(unittest.TestCase):
    def test_web_only_change_requires_separate_decision(self):
        packaged = b"prepared_ports:\n  80: 18080\n  8080: 18080\n"
        current = packaged + b"  22: 12222\n"
        for before, after in ((current, packaged), (packaged, current),
                              (packaged, packaged.rstrip()), (packaged, packaged.replace(b"\n", b"\r\n"))):
            with patch.object(review, "checked_plan") as capacity:
                result = review.upgrade_review(None, {}, reference={}, budget=None, installed=before,
                                               packaged=after, attributes_match=True)
                self.assertEqual(result, {"decision": "BLOCK", "policy": "policy_mismatch"})
                capacity.assert_not_called()

    def test_missing_invalid_and_non_boolean_checks(self):
        data = b"synthetic-private-marker"
        for missing in (None, b"", b" \n", data.decode(), bytearray(data),
                        b"x" * (review.POLICY_LIMIT + 1)):
            for left, right in ((missing, data), (data, missing), (missing, missing)):
                self.assertEqual(review.policy_gate(left, right, attributes_match=True),
                                 "missing_or_invalid_copy")
        for flag in (False, None, 1, "yes"):
            self.assertEqual(review.policy_gate(data, data, attributes_match=flag),
                             "attribute_check_incomplete")

    def test_exact_copy_cannot_override_a_block(self):
        for decision in ("BLOCK", "LAYOUT_CHECKS_ONLY"):
            with patch.object(review, "checked_plan", return_value={"decision": decision}) as plan:
                result = review.upgrade_review(None, {}, reference={}, budget=None,
                                               installed=b"same", packaged=b"same",
                                               attributes_match=True)
                self.assertEqual(result, {"decision": decision, "policy": "matched"})
                plan.assert_called_once()
