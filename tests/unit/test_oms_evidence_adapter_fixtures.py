"""ADR-0034 fixtures, run through the offline probe with an in-test candidate store.

Fixture-only: nothing here is runtime code. The candidate store below is the
smallest model of what D7/D8 ask of OMS, kept in the test on purpose.
"""

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from tools.oms_integration_fixture import Evidence, consume_batch

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "oms-evidence-adapter"
CASES = sorted(p.stem for p in FIXTURES.glob("*.json"))
PRIVATE_MARKERS = ("198.51.100.", "synthetic-login", "payload")


class Crash(Exception):
    """A crash between the candidate's durable acknowledgement and the cursor save."""


class CandidateStore:
    """Durable-on-return model: acknowledge answers only after recording the outcome."""

    def __init__(self) -> None:
        self.candidates: dict[str, Evidence] = {}
        self.quarantined: set[str] = set()

    def acknowledge(self, ref: Evidence) -> bool:
        if ref.evidence_id in self.quarantined:
            return True
        known = self.candidates.get(ref.evidence_id)
        if known is None:
            self.candidates[ref.evidence_id] = ref
        elif known.content_digest != ref.content_digest:
            del self.candidates[ref.evidence_id]
            self.quarantined.add(ref.evidence_id)
        return True


def run(case: dict) -> tuple[dict, CandidateStore]:
    store, cursor, status, refused = CandidateStore(), 0, "empty", None
    crash_at = case.get("crash_after_ack_offset")
    for index, batch in enumerate(case["batches"]):
        if batch is None:
            status = "unavailable"
            continue
        if not batch:
            status = "empty"
            continue
        saved: list[int] = []
        seen: list[int] = []

        def records():
            for offset, record in batch:
                seen.append(offset)
                yield offset, record

        def save(offset: int) -> None:
            if index == 0 and offset == crash_at:
                raise Crash
            saved.append(offset)

        start = cursor
        try:
            cursor = consume_batch(records(), cursor, store.acknowledge, save)
        except Crash:
            cursor = saved[-1] if saved else start
            continue
        except ValueError as error:
            cursor = saved[-1] if saved else start
            refused = {"offset": seen[-1], "reason": str(error)}
            status = "refused"
            continue
        stopped_early = len(seen) < len(batch) or (seen and seen[-1] != cursor)
        status = "gap_in_offsets" if stopped_early else "advanced"
    outcome = {
        "cursor": cursor,
        "candidates": {k: v.execution_state for k, v in sorted(store.candidates.items())},
        "quarantined": sorted(store.quarantined),
        "refused": refused,
        "status": status,
    }
    return outcome, store


def load(name: str) -> dict:
    case = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    assert case["schema"] == "azazel-nexus/oms-evidence-adapter-fixture/v1"
    assert case["synthetic"] is True and case["case"] == name
    return case


def test_every_rule_of_the_adr_has_a_case() -> None:
    rules = {load(name)["rule"] for name in CASES}
    for rule in ("D3", "D4", "D5", "D7", "D8", "D7/D8"):
        assert rule in rules
    assert {"observe-only", "missing-and-expired", "producer-gap", "gap-in-offsets", "invalid-input",
            "restart-after-ack", "duplicate", "conflict", "empty", "unavailable"} <= set(CASES)


@pytest.mark.parametrize("name", CASES)
def test_case_outcome(name: str) -> None:
    case = load(name)
    outcome, store = run(case)
    expect = case["expect"]
    for key in ("cursor", "candidates", "quarantined", "refused", "status"):
        assert outcome[key] == expect[key], key
    for ident, word in expect.get("availability", {}).items():
        assert store.candidates[ident].availability == word
    for ident, word in expect.get("coverage", {}).items():
        assert store.candidates[ident].coverage == word


@pytest.mark.parametrize("name", CASES)
def test_projection_keeps_no_private_field(name: str) -> None:
    _, store = run(load(name))
    dumped = json.dumps([asdict(ref) for ref in store.candidates.values()])
    for marker in PRIVATE_MARKERS:
        assert marker not in dumped


def test_would_is_never_upgraded_to_executed() -> None:
    outcome, _ = run(load("observe-only"))
    assert outcome["candidates"]["ev-0001"] == "would"


def test_replay_from_zero_is_stable() -> None:
    for name in ("duplicate", "conflict", "restart-after-ack"):
        first, _ = run(load(name))
        second, _ = run(load(name))
        assert first == second
