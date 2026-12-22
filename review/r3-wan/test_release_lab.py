from dataclasses import replace
from pathlib import Path
import unittest

from release_lab import BUNDLE, CANDIDATE, EDGE_DIGEST, Install, Loop, handoff, tally


def intervals():
    rows = []
    for i in range(3):
        at = i * 58000
        rows.append(dict(commit=CANDIDATE, boot=i, start=at, end=at+57600,
                         runtime=57600, audit_start=i*10, audit_end=i*10+1,
                         reason="renewal_reboot" if i else "start",
                         activation_complete=True, same_grants=True, services_active=True,
                         gateway_ready=True, audit_verified=True, audit_continues=True,
                         no_unplanned_stop=True, no_withdrawal=True, no_unplanned_restart=True,
                         no_ap_recurrence=True))
    return dict(schema="nexus-r5-review/1", intervals=rows, renewal=True)


class Handoff(unittest.TestCase):
    def setUp(self):
        self.inst = Install(CANDIDATE, BUNDLE, "0.2.4", EDGE_DIGEST, 0, 0, 0, True, True, True)
        self.spans = intervals()
        self.event = Loop(CANDIDATE, 1, 58010, 58020, "t", "t", "d", "d",
                          "i", "i", "i", "i", "i", 10, 11, 11, True, True, True, True)

    def test_sum(self):
        t = handoff(self.inst, self.spans, self.event)
        self.assertEqual(t.credited_seconds, 48*3600)
        self.assertEqual(t.excluded_gap_seconds, 800)
        self.assertTrue(t.renewal_complete)
        self.spans["renewal"] = False
        self.assertFalse(tally(self.spans).renewal_complete)
        self.spans["intervals"].pop()
        self.assertEqual(tally(self.spans).remaining_seconds, 57600)

    def test_edge_pin(self):
        pin = Path(__file__).resolve().parents[2] / "packaging/offline/edge-artifact-gateway.sha256"
        self.assertEqual(pin.read_text().split(), [EDGE_DIGEST, "azazel-edge-core-0.2.4-x86_64.tar.gz"])
        with self.assertRaises(ValueError):
            handoff(replace(self.inst, edge_digest="f"*64), self.spans, self.event)

    def test_install(self):
        for change in (dict(commit="previous"), dict(edge="0.2.3"), dict(bundle="other"),
                       dict(boot="boot2"), dict(finished=10), dict(audit_seq=1),
                       dict(synthetic=False), dict(verified=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                handoff(replace(self.inst, **change), self.spans, self.event)

    def test_loop(self):
        for k in ("commit", "boot", "intake_trace", "incident_digest",
                  "explained", "status", "ui", "audit"):
            with self.subTest(k=k), self.assertRaises(ValueError):
                handoff(self.inst, self.spans, replace(self.event, **{k:"different"}))
        for change in (dict(start=57990), dict(finish=116001), dict(finish=58000),
                       dict(recorded=10), dict(before=True), dict(after=3),
                       dict(incident=" "), dict(synthetic=False), dict(audit_verified=False),
                       dict(no_delivery_loss=False), dict(outside_confirmed=False)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                handoff(self.inst, self.spans, replace(self.event, **change))

    def test_discontinuity(self):
        for change in (dict(audit_start=0), dict(boot=0), dict(commit="stale"),
                       dict(runtime=57601), dict(start=57599), dict(reason="start"),
                       dict(activation_complete=False), dict(no_ap_recurrence=False),
                       dict(audit_continues=False), dict(no_withdrawal=False)):
            data = intervals()
            data["intervals"][1].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                tally(data)

    def test_idle_audit_and_gap(self):
        self.spans["intervals"][1]["audit_start"] = 1
        self.assertTrue(tally(self.spans).renewal_complete)
        self.spans["intervals"][1]["runtime"] -= 1
        self.assertEqual(tally(self.spans).remaining_seconds, 1)
        with self.assertRaises(ValueError):
            handoff(self.inst, self.spans, self.event)

    def test_seven_references(self):
        from release_lab import Advice, linked_review
        advice = Advice("i", True, True, True, "deterministic", "", "unknown", False)
        refs = dict.fromkeys(("edge", "intake", "explanation", "status", "ui", "audit", "mio"), "d")
        elapsed, state = linked_review(self.inst, self.spans, self.event, refs, advice)
        self.assertEqual(elapsed, handoff(self.inst, self.spans, self.event))
        self.assertEqual(state, "VISIBLE")
        for key in refs:
            with self.subTest(key=key), self.assertRaises(ValueError):
                linked_review(self.inst, self.spans, self.event, {**refs, key:"other"}, advice)

    def test_advice_states(self):
        from release_lab import Advice, correlate
        refs = dict.fromkeys(("edge", "intake", "explanation", "status", "ui", "audit", "mio"), "d")
        hint = Advice("i", True, False, False, "none", "fixture", "unknown", False)
        for changed, state in (
                ({}, "HANDOFF_ONLY"), (dict(handed_off=False), "NO_HANDOFF"),
                (dict(generated=True, method="deterministic"), "NOT_VISIBLE"),
                (dict(generated=True, method="fallback", visible=True), "VISIBLE")):
            self.assertEqual(correlate(self.event, refs, replace(hint, **changed)), state)
        for bad in (dict(visible=True), dict(can_enforce=True), dict(reason=""),
                    dict(incident="other"), dict(capability_effect=""),
                    dict(generated=True, visible=True, method="model"),
                    dict(generated=True, method="model"),
                    dict(generated=True), dict(visible=0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                correlate(self.event, refs, replace(hint, **bad))
