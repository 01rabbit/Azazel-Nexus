from dataclasses import replace
import unittest

from diagnostics import STAGES, inspect_path
from test_scope import INV, PUBLIC, W, S, PROPOSAL


class StageTests(unittest.TestCase):
    def inspect(self, samples):
        return inspect_path(INV, PUBLIC, W, samples, PROPOSAL)

    def test_each_gap_and_each_failure(self):
        for i, stage in enumerate(STAGES):
            missing = self.inspect(S[:i])
            self.assertEqual((missing.status, missing.stage, missing.observed), ("unknown", stage, i))
            for success, status in ((None, "unknown"), (False, "failed"), (1, "unknown")):
                result = self.inspect(S[:i] + (replace(S[i], success=success),) + S[i+1:])
                self.assertEqual((result.stage, result.status), (stage, status))

    def test_key_mismatch_and_reused_session(self):
        for i in (5, 6):
            for attr in ("pinned", "public_key"):
                trial = S[:i] + (replace(S[i], **{attr: False}),) + S[i+1:]
                self.assertEqual(self.inspect(trial).status, "stop")
        trial = S[:-1] + (replace(S[-1], connection=S[5].connection),)
        self.assertEqual(self.inspect(trial).reason, "session_not_independent")

    def test_foreign_outcome_and_free_text(self):
        for i in range(len(S)):
            wrong = replace(S[i], epoch=replace(W.epoch, endpoint=105), success=False)
            self.assertEqual(self.inspect(S[:i] + (wrong,)).reason, "binding_changed")
            result = self.inspect(S[:i] + ("untrusted-text",))
            self.assertNotIn("untrusted-text", repr(result))
            self.assertEqual(result.status, "unknown")

    def test_full_sample_is_never_a_grant(self):
        self.assertEqual(self.inspect(S).status, "sample_complete")
        self.assertEqual(self.inspect(S).reason, "candidate_only")
        self.assertEqual(self.inspect(S + S[-1:]).status, "unknown")
        self.assertEqual(inspect_path(INV, PUBLIC, replace(W, continuous=False), S, PROPOSAL).status,
                         "unknown")
