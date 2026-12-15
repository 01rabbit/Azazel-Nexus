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
HEADER = "| System | State | RAM class | Evidence |"
#: The issues that record an owner ratification. A ratification link to any
#: other issue is refused: adding one here is the deliberate step, and the
#: reviewer of that change is the check that the record exists.
RATIFICATION_ISSUES = frozenset({"115", "478"})
ISSUE_MARKDOWN = re.compile(
    r"\[#(\d+)\]\(https://github\.com/01rabbit/Azazel-Nexus/issues/(\d+)\)"
)


def _table_span(lines: list[str]) -> tuple[int, int]:
    """The line range of the candidate table: header, delimiter and rows."""

    starts = [i for i, line in enumerate(lines) if line == HEADER]
    assert len(starts) == 1, f"expected exactly one candidate table, found {len(starts)}"
    start = starts[0]
    assert lines[start + 1].startswith("| ---"), "the candidate table has no delimiter row"
    end = start + 2
    while end < len(lines) and lines[end].startswith("|"):
        end += 1
    return start, end


def _cells(row: str) -> list[str]:
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def _candidate_rows(text: str | None = None) -> list[list[str]]:
    """The rows of the candidate table, as cells, read by position."""

    lines = (text if text is not None else DOC.read_text(encoding="utf-8")).splitlines()
    start, end = _table_span(lines)
    return [_cells(line) for line in lines[start + 2:end]]


def _outside_candidate_table(text: str | None = None) -> str:
    """Every line of the document except the table's own line range.

    By position and not by content: a copy of a candidate row pasted
    elsewhere is outside the table and is checked like any other prose.
    """

    lines = (text if text is not None else DOC.read_text(encoding="utf-8")).splitlines()
    start, end = _table_span(lines)
    return " ".join(lines[:start] + lines[end:])


def _entry_problems(cells: list[str], doc_dir: Path) -> list[str]:
    """What is wrong with one candidate row; an empty list means nothing."""

    if len(cells) != 4:
        return [f"expected 4 cells, found {len(cells)}"]
    system, state, _ram, evidence = cells
    if system == "—":
        return []
    problems = []
    if state not in STATES:
        problems.append(f"state {state!r} is not one of the three")
    issues = ISSUE_MARKDOWN.findall(evidence)
    if any(text != url for text, url in issues):
        problems.append("an issue link whose text and target disagree")
    ratified = {number for number, _ in issues} & RATIFICATION_ISSUES
    if not ratified:
        problems.append("no link to a recorded ratification issue")
    unknown = {number for number, _ in issues} - RATIFICATION_ISSUES
    if unknown:
        problems.append(f"links to issues that are not ratification records: {sorted(unknown)}")
    if state == "`hardware-verified`":
        # Refused outright for now. A linked, existing file under
        # docs/evidence/ proves nothing about *this* entry: the record must be
        # matched to the machine, its firmware and configuration, name the
        # gate and be a passing result. That check, against the HIL record
        # contract, is a separate pull request and comes before the first row.
        problems.append("hardware-verified is not accepted until a record can be "
                        "matched to the entry, its gate and a passing result")
    for state_word in STATES:
        for other in (system, _ram, evidence):
            if state_word in other:
                problems.append(f"a state word outside the State column: {state_word}")
    return problems


def test_every_entry_carries_a_state_and_a_ratification_link():
    """A name without its state word reads as a recommendation, and a state
    without a linked record is a name somebody typed."""

    rows = _candidate_rows()
    assert rows, "the candidate table is gone"
    for cells in rows:
        assert _entry_problems(cells, DOC.parent) == [], cells


def test_the_pilot_entry_links_the_issue_that_ratified_it():
    pilots = [cells for cells in _candidate_rows() if cells[1] == "`8 GiB pilot target`"]
    assert len(pilots) == 1, "exactly one pilot target is ratified"
    numbers = {number for number, _ in ISSUE_MARKDOWN.findall(pilots[0][3])}
    assert "478" in numbers


# -- the checks themselves, against rows that must fail ----------------------

GOOD_ROW = ("| Example machine | `8 GiB pilot target` | nominal 8 GB | owner ratification: "
            "[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478) |")


def _doc(*rows: str, after: str = "") -> str:
    return "\n".join(["# t", "", HEADER, "| --- | --- | --- | --- |", *rows, "", after])


def test_the_good_row_passes_so_the_negative_cases_mean_something():
    [cells] = _candidate_rows(_doc(GOOD_ROW))
    assert _entry_problems(cells, DOC.parent) == []


@pytest.mark.parametrize("evidence, expected", [
    ("[#999](https://github.com/01rabbit/Azazel-Nexus/issues/999)",
     "no link to a recorded ratification issue"),
    ("https://github.com/01rabbit/Azazel-Nexus/issues/478",
     "no link to a recorded ratification issue"),
    ("[#478](https://github.com/01rabbit/Azazel-Nexus/issues/115)",
     "an issue link whose text and target disagree"),
    ("[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478), "
     "[#12](https://github.com/01rabbit/Azazel-Nexus/issues/12)",
     "not ratification records"),
    ("[#478](https://github.com/someone-else/Azazel-Nexus/issues/478)",
     "no link to a recorded ratification issue"),
], ids=["any-issue", "bare-url", "text-target-mismatch", "extra-issue", "other-repo"])
def test_a_ratification_link_that_is_not_a_record_is_refused(evidence, expected):
    row = f"| Example machine | `8 GiB pilot target` | nominal 8 GB | {evidence} |"
    [cells] = _candidate_rows(_doc(row))
    assert any(expected in p for p in _entry_problems(cells, DOC.parent))


def _some_record(pattern):
    found = sorted((REPO / "docs" / "evidence").glob(pattern))
    assert found, f"no evidence file matching {pattern}"
    return found[0].name


@pytest.mark.parametrize("evidence", [
    "[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478), evidence/hg-01.md",
    "[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478), "
    "[record](evidence/does-not-exist.md)",
    "[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478), [record](first-light.md)",
    # A real file under docs/evidence/ about something else entirely: an Arm
    # VM run, which is never hardware evidence.
    "[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478), "
    f"[record](evidence/{_some_record('arm-vm-acceptance-*.md')})",
    # A real record of a bootstrap step, unrelated to any hardware gate.
    "[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478), "
    f"[record](evidence/{_some_record('bootstrap-*.json')})",
    # A record that says it failed.
    "[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478), "
    "[HG-01 failed](evidence/hg-01-failed.md)",
], ids=["plain-string", "missing-file", "not-under-evidence", "unrelated-vm-record",
        "unrelated-bootstrap-record", "failed-record"])
def test_hardware_verified_is_refused_whatever_it_links(evidence):
    """Ratification can choose a machine. Only a record matched to the entry,
    its gate and a passing result can verify one; no check does that matching
    yet, so every such row is refused, an existing file included."""

    row = f"| Example machine | `hardware-verified` | nominal 8 GB | {evidence} |"
    [cells] = _candidate_rows(_doc(row))
    assert any("hardware-verified is not accepted" in p
               for p in _entry_problems(cells, DOC.parent))


def test_no_row_is_hardware_verified_today():
    assert all(cells[1] != "`hardware-verified`" for cells in _candidate_rows())


def test_the_document_says_why_hardware_verified_is_closed():
    assert "**No row may be `hardware-verified` yet.**" in _flat()


@pytest.mark.parametrize("row, expected", [
    ("| Example machine | `8 GiB pilot target` | nominal 8 GB |", "expected 4 cells"),
    ("| Example machine `8 GiB pilot target` | pilot | nominal 8 GB | "
     "[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478) |", "not one of the three"),
    ("| Example machine | `pilot` | nominal 8 GB `8 GiB pilot target` | "
     "[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478) |", "outside the State column"),
], ids=["short-row", "state-in-system", "state-in-ram"])
def test_a_row_is_read_by_column(row, expected):
    [cells] = _candidate_rows(_doc(row))
    assert any(expected in p for p in _entry_problems(cells, DOC.parent))


def test_a_candidate_row_copied_outside_the_table_is_outside_it():
    """The copy is prose a reader can find without the table around it."""

    text = _doc(GOOD_ROW, after="Some paragraph.\n\n" + GOOD_ROW)
    assert "Example machine" in _outside_candidate_table(text)
    assert "Example machine" not in _outside_candidate_table(_doc(GOOD_ROW))


def test_a_second_candidate_table_is_refused():
    with pytest.raises(AssertionError, match="exactly one candidate table"):
        _candidate_rows(_doc(GOOD_ROW, after=f"{HEADER}\n| --- | --- | --- | --- |\n{GOOD_ROW}"))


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


#: Words that stand in a `System` cell without naming a machine. Kept small
#: and generic on purpose: a list of English qualifiers ages far better than a
#: list of vendors, which is the failure this derivation exists to avoid.
_GENERIC_WORDS = frozenset({
    "amd64", "arm64", "class", "example", "generic", "linux", "machine",
    "new", "pro", "rugged", "system", "unit", "used", "x86", "x86_64",
})

#: A token that could be a vendor or a model: a letter, then letters, digits
#: or hyphens. Two characters or fewer is not a name a reader would find.
_NAME_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9-]{2,}")


def _machine_names(text: str | None = None) -> set[str]:
    """The machine names the candidate table actually carries, lower case.

    Read from the `System` cell up to the first `(` or `,`: what follows is
    the configuration code and the qualifiers, not the name a reader would
    search for.
    """

    names: set[str] = set()
    for cells in _candidate_rows(text):
        head = re.split(r"[(,]", cells[0], maxsplit=1)[0]
        names.update(
            word
            for word in (m.group(0).lower() for m in _NAME_TOKEN.finditer(head))
            if word not in _GENERIC_WORDS
        )
    return names


def _documents_other_than_the_candidate_doc() -> list[Path]:
    return [
        path
        for path in [*(REPO / "docs").rglob("*.md"), REPO / "README.md", REPO / "CONTRIBUTING.md"]
        if path != DOC
    ]


def _documents_naming(name: str) -> list[str]:
    pattern = re.compile(r"\b" + re.escape(name.lower()) + r"\b")
    return [
        path.name
        for path in _documents_other_than_the_candidate_doc()
        if pattern.search(path.read_text(encoding="utf-8").lower())
    ]


#: Machines that have held a state in the table. A name stays here after its
#: row changes: retiring a row is not a reason for the machine it named to
#: become sayable everywhere else.
_RATIFIED_BEFORE = ("Toughbook", "Panasonic", "CF-20")


@pytest.mark.parametrize("vendor", _RATIFIED_BEFORE)
def test_the_pilot_machine_is_named_in_no_other_document(vendor):
    """CONTRIBUTING.md allows the name in the candidate table only. A second
    mention elsewhere is the one a reader finds without the state word."""

    assert _documents_naming(vendor) == [], f"{vendor} appears in {_documents_naming(vendor)}"


def test_every_machine_the_table_names_is_named_in_no_other_document():
    """The check above is a fixed list, so it protects the machine that was
    ratified when the list was written and no other.

    The hole that leaves: ratify a different machine and the fixed list still
    guards the old one. The new machine may then be typed into any other
    document and nothing fails -- which is the moment this guard is most
    needed, because a machine is most written about when it is chosen.

    So this one is derived from the table. Whatever the `System` column names
    is protected everywhere else from the commit that names it, without
    waiting for anyone to remember a list.
    """

    names = _machine_names()
    assert names, "no machine name was derived: the guard below would be vacuous"
    problems = [
        f"{name} appears in {naming}"
        for name, naming in ((n, _documents_naming(n)) for n in sorted(names))
        if naming
    ]
    assert problems == [], "; ".join(problems)


@pytest.mark.parametrize("system, expected", [
    ("Panasonic TOUGHBOOK CF-20 (CF-20E0193VJ), used unit",
     {"panasonic", "toughbook", "cf-20"}),
    ("Getac B360 (B360-XYZ), new unit", {"getac", "b360"}),
    ("Durabook S14I, used unit", {"durabook", "s14i"}),
    ("Generic rugged PC", set()),
])
def test_a_machine_name_is_read_from_the_system_cell(system, expected):
    """The derivation itself, against cells it has not seen. A derivation that
    quietly returned nothing would disarm the guard above while still passing.
    """

    row = GOOD_ROW.replace("| Example machine |", f"| {system} |", 1)
    assert _machine_names(_doc(row)) == expected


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
