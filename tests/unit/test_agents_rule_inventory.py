"""The rule inventory is checked, not trusted.

`docs/development/agents-rule-inventory.md` records every rule in the root
`AGENTS.md` with what currently refuses a violation of it (#626 B). A table of
that kind rots in two directions: a rule is added to `AGENTS.md` and never
enters the table, or the table goes on naming a test or a module that has since
been renamed or deleted. Both failures are silent, and both leave the
restructure working from a list that no longer describes the repository.

So the table is read here. A heading in `AGENTS.md` with no rules recorded
under it is a finding, and so is a row that names a file which is not on disk.

What this cannot check is whether a row's wording still matches the sentence it
came from; that stays a reviewer's job. It can check that the row exists, that
it is numbered, and that everything it points at is real.
"""

from __future__ import annotations

import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
INVENTORY = REPO / "docs" / "development" / "agents-rule-inventory.md"
AGENTS = REPO / "AGENTS.md"

#: A table row for one rule: `| R-07 | ... |`.
_ROW = re.compile(r"^\| (R-\d+) \|")

#: A relative link in the document, without any fragment.
_LINK = re.compile(r"\]\((\.\.?/[^)#]+)")

#: The destination keys the document defines, and nothing else.
_DESTINATIONS = frozenset({"ROOT", "AUTH", "RET", "FLOW", "EXIST"})

#: Which rules came from which section of `AGENTS.md`, written out rather than
#: inferred. A heading absent from this map, or a heading here that `AGENTS.md`
#: no longer has, is a finding: the first means a section entered the root file
#: without entering the inventory, the second means a section left and its rules
#: were not re-homed. Matching on the words of a heading was tried first and is
#: not a check -- a new section called "Quarantine protocol for untrusted
#: bundles" passed it, because "protocol" occurs elsewhere in the inventory.
_SECTIONS: dict[str, tuple[str, ...]] = {
    "Instructions for coding agents": ("R-01",),
    "The one goal right now: first light": ("R-02", "R-03", "R-04", "R-05"),
    "Execution handoff and post-first-light target": ("R-06", "R-07", "R-08"),
    "Work selection and handoff for humans and coding agents": (
        "R-09", "R-10", "R-11", "R-12", "R-13", "R-14", "R-15", "R-16", "R-17",
    ),
    "The rule that is never traded": ("R-18", "R-19", "R-20"),
    "Removed: do not rebuild": tuple(f"R-{n:02d}" for n in range(21, 50)),
    "Being removed next: do not extend": ("R-50", "R-51"),
    "Working in this repository": tuple(f"R-{n:02d}" for n in range(52, 60)),
}


def _text(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def _rows() -> list[str]:
    return [line for line in _text(INVENTORY).splitlines() if _ROW.match(line)]


def _cells(row: str) -> list[str]:
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def test_the_inventory_exists() -> None:
    assert INVENTORY.is_file(), f"{INVENTORY} is the inventory #626 B asks for"


def test_every_rule_is_numbered_once_and_in_order() -> None:
    """A gap or a repeat means a rule was dropped or counted twice."""

    identifiers = [_ROW.match(row).group(1) for row in _rows()]
    assert identifiers, "the inventory records no rules"
    expected = [f"R-{number:02d}" for number in range(1, len(identifiers) + 1)]
    assert identifiers == expected


def test_every_row_is_complete() -> None:
    """Six columns, none of them empty: a blank is an unanswered question."""

    for row in _rows():
        cells = _cells(row)
        identifier = cells[0]
        assert len(cells) == 6, f"{identifier}: {len(cells)} columns, expected 6"
        for column, cell in zip(
            ("ID", "Rule", "Basis", "Scope", "Enforced by", "Destination"), cells
        ):
            assert cell, f"{identifier}: the {column} column is empty"


def test_every_destination_is_one_the_document_defines() -> None:
    for row in _rows():
        cells = _cells(row)
        named = set(re.findall(r"`([A-Z]+)`", cells[5]))
        assert named, f"{cells[0]}: the destination names no key"
        unknown = named - _DESTINATIONS
        assert not unknown, f"{cells[0]}: unknown destination {sorted(unknown)}"


def test_every_file_the_inventory_names_is_on_disk() -> None:
    """A renamed guard must not leave the table pointing at nothing."""

    base = INVENTORY.parent
    broken = [
        target
        for target in sorted(set(_LINK.findall(_text(INVENTORY))))
        if not (base / target).resolve().exists()
    ]
    assert not broken, f"the inventory names files that do not exist: {broken}"


def test_every_agents_heading_is_accounted_for() -> None:
    """A section added to `AGENTS.md` must enter the inventory.

    This is the check that matters most. Without it the root file can grow a
    new prohibition that the restructure then never sees.
    """

    headings = [
        line.lstrip("#").strip()
        for line in _text(AGENTS).splitlines()
        if re.match(r"^#{1,3} ", line)
    ]
    assert headings == list(_SECTIONS), (
        "AGENTS.md sections and the inventory's record of them disagree; "
        f"added {sorted(set(headings) - set(_SECTIONS))}, "
        f"gone {sorted(set(_SECTIONS) - set(headings))}"
    )


def test_every_rule_belongs_to_exactly_one_section() -> None:
    """The map and the table describe the same set of rules."""

    mapped = [identifier for rules in _SECTIONS.values() for identifier in rules]
    assert len(mapped) == len(set(mapped)), "a rule is claimed by two sections"
    recorded = [_ROW.match(row).group(1) for row in _rows()]
    assert sorted(mapped) == sorted(recorded), (
        f"unrecorded {sorted(set(mapped) - set(recorded))}, "
        f"unmapped {sorted(set(recorded) - set(mapped))}"
    )


def test_the_counts_in_the_prose_match_the_table() -> None:
    """The findings section states numbers; they are recomputed here.

    A count written by hand drifts the first time a row's enforcement changes,
    and a drifted count is what a reader takes away from the document.
    """

    rows = _rows()
    prose_only = [row for row in rows if "なし (prose only)" in row]
    partial = [row for row in rows if _cells(row)[4].startswith("partial")]
    inventory = _text(INVENTORY)

    spelled = {
        21: "Twenty-one", 22: "Twenty-two", 23: "Twenty-three", 24: "Twenty-four",
        5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine",
        27: "twenty-seven", 28: "twenty-eight", 29: "twenty-nine", 30: "thirty",
    }
    assert f"**{spelled[len(prose_only)]} of the fifty-nine rules" in inventory, (
        f"{len(prose_only)} rules are prose-only; the prose says otherwise"
    )
    assert f"and {spelled[len(partial)]} more" in inventory, (
        f"{len(partial)} rules are partly held; the prose says otherwise"
    )
    assert f"{spelled[len(prose_only) + len(partial)]} in all" in inventory
    assert len(rows) == 59, (
        f"{len(rows)} rules recorded; the prose says fifty-nine. Update both."
    )


@pytest.mark.parametrize(
    "gap",
    ["R-17", "R-57", "R-58", "R-21"],
    ids=["the-six-nevers", "status-vocabulary", "hardware-identifiers", "exposure-tier"],
)
def test_each_named_gap_is_still_recorded_as_a_gap(gap: str) -> None:
    """The four absolute prohibitions the inventory found unguarded.

    If one of them gains a check, this fails -- which is the point: the
    findings section then has to be rewritten rather than left claiming a gap
    that someone has since closed.
    """

    row = next(r for r in _rows() if _ROW.match(r).group(1) == gap)
    assert _cells(row)[4].startswith("partial"), (
        f"{gap} is no longer partly held; update the findings section"
    )
    assert gap in _text(INVENTORY).split("## What the inventory found")[1]
