import unittest
from dataclasses import replace
from r4 import CANDIDATE, Evidence, review

OK = Evidence(CANDIDATE, "inc-7", "inc-7", "inc-7", "inc-7", "inc-7",
              "inc-7", "inc-7", "sha256:e7", "sha256:e7", "sha256:e7",
              "sha256:e7", "sha256:e7", "sha256:e7", True, 80, True,
              "inc-7", "sha256:e7", "observe", True, False, True)


class R4(unittest.TestCase):
    def test_same_incident(self):
        self.assertTrue(review(OK)["mio_advisory_only"])

    def test_refusals(self):
        for change in (
            {"commit": "old"}, {"synthetic": False}, {"ui_incident": "inc-8"},
            {"audit_verified": False}, {"web_port": 22}, {"wan_denied": False},
            {"mio_incident": "inc-8"}, {"mio_evidence_hash": "sha256:other"},
            {"edge_evidence_hash": "sha256:other"},
            {"intake_evidence_hash": "sha256:other"},
            {"audit_evidence_hash": "sha256:other"},
            {"mio_verdict": "isolate"}, {"mio_model_free": False},
            {"mio_can_enforce": True},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                review(replace(OK, **change))
