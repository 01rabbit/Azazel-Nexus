"""The candidate document names a machine only as a ratified entry (#115, #478).

The failure it exists to prevent: a machine appears in a document as an
"option", a reader takes it for a tested one, and the empty compatibility
table that `support-matrix.md` §6 keeps empty on purpose has been defeated by
a file somewhere else.

The owner ratified the first 8 GiB pilot machine on 2026-12-02. So the
document is checked for where a name may stand (the candidate table, and no
other place in the documents), for the state word every entry carries, for a
linked ratification record, and for the rule that `hardware-verified` needs
evidence of its own.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DOC = REPO / "docs" / "deployment-candidates.md"


def _flat() -> str:
    return " ".join(DOC.read_text(encoding="utf-8").split())


def test_the_document_exists_and_is_reachable_from_the_readme():
    assert DOC.is_file()
    assert "docs/deployment-candidates.md" in (REPO / "README.md").read_text(
        encoding="utf-8"
    )


STATES = ("`evaluation candidate`", "`8 GiB pilot target`", "`hardware-verified`")
ISSUE_LINK = re.compile(r"https://github\.com/01rabbit/Azazel-Nexus/issues/\d+")


def _candidate_rows() -> list[str]:
    """The rows of the candidate table, read as a table and not as prose."""

    lines = DOC.read_text(encoding="utf-8").splitlines()
    header = lines.index("| System | State | RAM class | Evidence |")
    rows = []
    for line in lines[header + 2:]:
        if not line.startswith("|"):
            break
        rows.append(line)
    return rows


def _outside_candidate_table() -> str:
    rows = set(_candidate_rows())
    return " ".join(
        line for line in DOC.read_text(encoding="utf-8").splitlines() if line not in rows
    )


def test_every_entry_carries_a_state_and_a_ratification_link():
    """A name without its state word reads as a recommendation, and a state
    without a linked record is a name somebody typed."""

    rows = _candidate_rows()
    assert rows, "the candidate table is gone"
    for row in rows:
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        assert len(cells) == 4, row
        system, state, _ram, evidence = cells
        if system == "—":
            continue
        assert state in STATES, f"{system}: state {state!r} is not one of the three"
        assert ISSUE_LINK.search(evidence), f"{system}: no linked ratification record"


def test_hardware_verified_needs_a_gate_record_not_an_issue():
    """Ratification can choose a machine. Only a gate record can verify one."""

    for row in _candidate_rows():
        if "`hardware-verified`" in row:
            assert "evidence/" in row, f"hardware-verified without a gate record: {row}"


@pytest.mark.parametrize(
    "vendor",
    ["Advantech", "Axiomtek", "OnLogic", "Getac", "Durabook", "Toughbook",
     "Protectli", "Supermicro", "ThinkCentre", "NUC", "Kontron", "Moxa",
     "Neousys", "ADLINK", "AAEON", "Beelink", "Minisforum", "ASRock",
     "Panasonic", "CF-20"],
)
def test_no_vendor_or_product_name_appears_outside_the_table(vendor):
    """A curated list, because a machine reaches a document by being typed
    into it and the typing is what this catches. The table is the one place a
    name may stand, next to its state word."""

    assert vendor.lower() not in _outside_candidate_table().lower(), f"{vendor} was named"


@pytest.mark.parametrize("vendor", ["Toughbook", "Panasonic", "CF-20"])
def test_the_pilot_machine_is_named_in_no_other_document(vendor):
    """CONTRIBUTING.md allows the name in the candidate table only. A second
    mention elsewhere is the one a reader finds without the state word."""

    others = [
        path
        for path in [*(REPO / "docs").rglob("*.md"), REPO / "README.md", REPO / "CONTRIBUTING.md"]
        if path != DOC
    ]
    pattern = re.compile(r"\b" + re.escape(vendor.lower()) + r"\b")
    named = [p.name for p in others if pattern.search(p.read_text(encoding="utf-8").lower())]
    assert named == [], f"{vendor} appears in {named}"


@pytest.mark.parametrize("state", STATES)
def test_the_three_states_are_defined(state):
    assert state in _flat()


def test_an_entry_requires_ratification_and_evidence():
    flat = _flat()
    assert "owner ratification and a linked evidence record" in flat
    assert "A name in a document is not an entry." in flat


def test_it_records_who_selected_the_pilot_machine_and_that_it_proves_nothing():
    """The honest answer to "which machine": the owner chose it, the choice is
    on record, and being chosen is not a result."""

    flat = _flat()
    assert "**The first pilot machine was selected by owner decision on 2026-12-02**" in flat
    assert "issues/478" in flat
    assert "Being chosen produces no result." in flat


def test_it_makes_no_claim_about_suitability_from_a_name():
    """Checked on the body only. §4 is the prohibition itself, and a scan
    that could not tell a ban from a claim would be a scan that forces the
    ban to be written in words nobody recognises."""

    body, _, prohibition = DOC.read_text(encoding="utf-8").partition(
        "## 4. What must not be written here"
    )
    assert prohibition, "the prohibition section is gone"
    flat = " ".join(body.split()).lower()
    for claim in ("recommended machine", "field-proven", "military-grade", "certified for"):
        assert claim not in flat


def test_it_does_not_restate_the_measurement_thresholds():
    """A second copy of a threshold is the copy that goes stale. The class
    table is the selector's own and is cited; the sampling numbers are not
    repeated at all."""

    flat = _flat()
    assert "60 samples" not in flat
    assert "MIN_SAMPLES" not in flat
    assert "not restated as numbers here" in flat


def test_the_class_table_agrees_with_the_selector():
    """Read from the code, so the two cannot drift."""

    from azazel_nexus.resource_profile import ResourceProfile, select_profile

    flat = _flat()
    assert "`7168` – `15359` | `core`" in flat
    assert select_profile(7168) is ResourceProfile.CORE
    assert select_profile(15359) is ResourceProfile.CORE
    assert select_profile(7167) is ResourceProfile.DIAGNOSTIC
    assert select_profile(15360) is ResourceProfile.LITE


def test_it_carries_no_machine_identity():
    text = DOC.read_text(encoding="utf-8")
    assert re.search(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", text) is None
    assert re.findall(r"\b[0-9a-fA-F]{16,}\b", text) == []
