"""Every retired vocabulary stays out of the live one.

Four capabilities were removed before first light: Deception (ADR-0012), the
Knowledge Context full-node consumer (ADR-0013), the remote inference
transport (ADR-0014) and the local model path (ADR-0016). Where a removal
took words out of a set this build still reads -- a route word, a Mission
Pack kind, a capability record's reason key -- the module that lost them
declares them in a `RETIRED_*` frozenset beside the live set. An older
build's record stays readable in exactly the vocabulary it was written in,
and the word is never written again.

`docs/development/retired-capabilities.md` carries the same instruction as
prose, under "Removed: do not rebuild"; it was part of `AGENTS.md` until #626 B
moved it there. Prose is read by whoever thinks to read it; these declarations
are the instruction as data, and this module is the guard over them:

- every declaration is named in `_GUARDS`, so adding one without a guard fails
  here rather than passing unnoticed;
- the live sibling of each declaration holds none of its words;
- a live vocabulary is pinned against its own literal membership, not against
  the constant that defines it, so adding a member to it fails.

`tests/unit/test_routing.py` is where that pattern was first written, and it
remains the fuller example for one module: it also refuses the provider-era
names as dead code, the imports that would give the module a clock or an
egress path, and any executable verb at all. `routing.RETIRED_ROUTE_WORDS` and
`mission_pack.RETIRED_KINDS` are checked in their own modules too; this one
exists so that the set of declarations is covered completely.

What this does *not* do: `retired_residue` answers what a pre-first-light
*install* left on a host, and refuses such a host. This answers what a later
change put back into the source tree. Neither stands in for the other.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

import azazel_nexus
import azazel_nexus_runtime
from azazel_nexus import activation_approval_v2 as approval_module
from azazel_nexus import capability as capability_module
from azazel_nexus import local_advisory as local_advisory_module
from azazel_nexus import mio_status as mio_status_module
from azazel_nexus import mission_pack as mission_pack_module
from azazel_nexus import routing as routing_module
from azazel_nexus_runtime import decoy_contract as decoy_module

_PACKAGE = pathlib.Path(azazel_nexus.__file__).parent

#: Both packages are scanned. `runtime` holds the decoy contract and the unit
#: profiles, so a retirement declared only there would otherwise be unguarded.
#: `__init__` and `runtime_paths` exist in both, so a module is keyed by the
#: package it came from, not by its stem alone.
_PACKAGES = (
    ("", _PACKAGE),
    ("runtime.", pathlib.Path(azazel_nexus_runtime.__file__).parent),
)

#: Every retired vocabulary and the test here that keeps its words out of the
#: live one. A declaration absent from this map is a prohibition nothing
#: enforces, which is what `test_every_retired_vocabulary_has_a_guard` is for.
_GUARDS: dict[tuple[str, str], str] = {
    ("activation_approval_v2", "RETIRED_APPROVAL_SCHEMAS"):
        "test_no_live_approval_schema_is_retired",
    ("capability", "RETIRED_CAPABILITIES"):
        "test_no_live_capability_is_retired",
    ("runtime.decoy_contract", "RETIRED_DECOY_NAMES"):
        "test_no_live_decoy_name_is_retired",
    ("local_advisory", "RETIRED_FAST_ASSISTANCE_KEYS"):
        "test_the_live_fast_assistance_reader_consults_its_retirement",
    ("mio_status", "RETIRED_HEALTH_KEYS"):
        "test_no_live_status_vocabulary_is_retired",
    ("mio_status", "RETIRED_REASON_KEYS"):
        "test_no_live_status_vocabulary_is_retired",
    ("mio_status", "RETIRED_TOPOLOGY_REASONS"):
        "test_no_live_status_vocabulary_is_retired",
    ("mission_pack", "RETIRED_KINDS"):
        "test_no_live_pack_kind_is_retired",
    ("routing", "RETIRED_ROUTE_WORDS"):
        "test_no_live_route_word_is_retired",
}


def _vocabulary(node: ast.expr) -> frozenset[str] | None:
    """The words of `frozenset({"a", "b"})`, or `None` for anything else.

    A `RETIRED_*` name bound to something other than a frozenset of string
    literals is not a vocabulary -- `incident_explain.RETIRED_LOCAL_ROUTE` is
    one reason code, not a set of them -- and is not collected.
    """

    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
        return None
    if node.func.id != "frozenset" or len(node.args) != 1 or node.keywords:
        return None
    argument = node.args[0]
    if not isinstance(argument, ast.Set):
        return None
    words = []
    for element in argument.elts:
        if not isinstance(element, ast.Constant) or type(element.value) is not str:
            return None
        words.append(element.value)
    return frozenset(words)


def _declared_retirements(source: str | None = None,
                          module: str = "synthetic") -> dict[tuple[str, str], frozenset[str]]:
    """Every module-level `RETIRED_* = frozenset({...})` in the package.

    Read with `ast` rather than by import, so a module that needs an optional
    integration extra is covered like any other.
    """

    files = ([(module, source)] if source is not None
             else [(prefix + path.stem, path.read_text(encoding="utf-8"))
                   for prefix, package in _PACKAGES
                   for path in sorted(package.glob("*.py"))])
    found: dict[tuple[str, str], frozenset[str]] = {}
    for stem, text in files:
        for statement in ast.parse(text).body:
            if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
                continue
            target = statement.targets[0]
            if not isinstance(target, ast.Name) or not target.id.startswith("RETIRED_"):
                continue
            words = _vocabulary(statement.value)
            if words is not None:
                found[(stem, target.id)] = words
    return found


def test_every_retired_vocabulary_has_a_guard() -> None:
    """A retirement declared and not guarded is prose with a frozenset around
    it. A guard named for a declaration that is gone is a guard over nothing."""

    declared = set(_declared_retirements())
    assert declared == set(_GUARDS), (
        f"declared without a guard: {sorted(declared - set(_GUARDS))}; "
        f"guarded but no longer declared: {sorted(set(_GUARDS) - declared)}")


def test_each_guard_named_in_the_map_exists_here() -> None:
    missing = sorted({name for name in _GUARDS.values()
                      if name not in globals()})
    assert missing == [], f"_GUARDS names tests that do not exist: {missing}"


def test_no_live_decoy_name_is_retired() -> None:
    """ADR-0029 rebuilt a decoy; it did not bring the removed one's names back.

    Exact membership, because the live `azdecoyshape` contains the retired
    `azdecoy`: a substring check here would refuse a current account, and a
    reviewer who saw that fire once would be right to delete the check.
    """

    live = set(decoy_module.DECOY_ACCOUNTS) | set(decoy_module.DECOY_UNITS)
    live |= set(decoy_module.DECOY_SOCKETS)
    assert not live & decoy_module.RETIRED_DECOY_NAMES
    assert "azdecoyshape" in live, "the live account this exactness is for is gone"
    assert "azdecoy" in decoy_module.RETIRED_DECOY_NAMES
    assert "exposure_tier" in decoy_module.RETIRED_DECOY_NAMES, (
        "the exposure tier is the one removed term with no file and no account, "
        "so this declaration is all that refuses it")


def test_no_live_approval_schema_is_retired() -> None:
    """v3 was the exposure tier's approval and left with ADR-0012."""

    assert approval_module.SCHEMA_V2 not in approval_module.RETIRED_APPROVAL_SCHEMAS
    assert approval_module.SCHEMA_V2.endswith("/v2")
    assert all(schema.endswith("/v3")
               for schema in approval_module.RETIRED_APPROVAL_SCHEMAS)


def test_no_live_route_word_is_retired() -> None:
    live = {route.value for route in routing_module.Route}
    assert not live & routing_module.RETIRED_ROUTE_WORDS
    assert routing_module.ROUTE_ORDER == tuple(routing_module.Route)


def test_no_live_pack_kind_is_retired() -> None:
    assert not mission_pack_module.KINDS & mission_pack_module.RETIRED_KINDS


def test_no_live_status_vocabulary_is_retired() -> None:
    assert not mio_status_module.REASON_KEYS & mio_status_module.RETIRED_REASON_KEYS
    assert not mio_status_module.HEALTH_KEYS & mio_status_module.RETIRED_HEALTH_KEYS
    live_reasons = mio_status_module.RESOURCE_REASONS | mio_status_module.HEALTH_REASONS
    assert not live_reasons & mio_status_module.RETIRED_TOPOLOGY_REASONS


def test_no_live_capability_is_retired() -> None:
    live = (frozenset(capability_module.CORE_CAPABILITIES)
            | frozenset(capability_module._CAPABILITY_SOURCE))
    assert not live & capability_module.RETIRED_CAPABILITIES


def test_the_live_fast_assistance_reader_consults_its_retirement() -> None:
    """The refusal must read the declaration, not a copy of it.

    `read_fast_assistance` refuses a result carrying a retired key. A copied
    literal would pass this module's other checks and then drift from the
    declaration the moment one is added to it, so what is checked here is the
    reference itself.
    """

    source = pathlib.Path(local_advisory_module.__file__).read_text(encoding="utf-8")
    reader = next(
        node for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name == "read_fast_assistance")
    read = {node.id for node in ast.walk(reader) if isinstance(node, ast.Name)}
    assert "RETIRED_FAST_ASSISTANCE_KEYS" in read


#: The live vocabularies, written out. A test that compares a constant with
#: itself moves with every edit to it and refuses nothing; these are the
#: literal memberships, so adding a word fails here and the diff says which.
_PINNED: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "capability.CORE_CAPABILITIES": (
        frozenset(capability_module.CORE_CAPABILITIES),
        frozenset({"evidence", "evaluators", "arbiter_interface", "audit",
                   "operator_plane", "deterministic_explanations"})),
    "capability._CAPABILITY_SOURCE": (
        frozenset(capability_module._CAPABILITY_SOURCE),
        frozenset({"extended_knowledge", "knowledge_lite", "edge_baseline"})),
    "mio_status.REASON_KEYS": (
        frozenset(mio_status_module.REASON_KEYS),
        frozenset({"profile", "resource", "health"})),
    "mio_status.HEALTH_KEYS": (
        frozenset(mio_status_module.HEALTH_KEYS),
        frozenset({"local"})),
    "mission_pack.KINDS": (
        frozenset(mission_pack_module.KINDS),
        frozenset({"knowledge_lite", "adapter", "policy", "runbook",
                   "reasoning_playbook"})),
}


@pytest.mark.parametrize("vocabulary", sorted(_PINNED))
def test_a_live_vocabulary_is_pinned_against_its_own_membership(vocabulary: str) -> None:
    live, expected = _PINNED[vocabulary]
    assert live == expected, (
        f"{vocabulary} gained {sorted(live - expected)} "
        f"and lost {sorted(expected - live)}")


def test_the_reader_finds_a_newly_declared_retirement() -> None:
    """The coverage test is only as good as what the reader sees."""

    found = _declared_retirements(
        'RETIRED_VERBS = frozenset({"mio.context.observe"})\n', module="new_module")
    assert found == {("new_module", "RETIRED_VERBS"): frozenset({"mio.context.observe"})}


@pytest.mark.parametrize("source", [
    'RETIRED_LOCAL_ROUTE = "retired_local_route"\n',
    'RETIRED_KINDS = {"model"}\n',
    'RETIRED_KINDS = frozenset(_load())\n',
    'RETIRED_KINDS = frozenset({SOME_NAME})\n',
    'def f():\n    RETIRED_KINDS = frozenset({"model"})\n',
])
def test_the_reader_collects_only_a_literal_vocabulary(source: str) -> None:
    assert _declared_retirements(source) == {}


@pytest.mark.parametrize("live,retired,disjoint", [
    (frozenset({"deterministic handoff"}), frozenset({"local", "remote"}), True),
    (frozenset({"deterministic handoff", "local"}), frozenset({"local", "remote"}), False),
    (frozenset(), frozenset({"model"}), True),
    (frozenset({"model"}), frozenset({"model"}), False),
])
def test_a_retired_word_in_a_live_vocabulary_is_a_finding(
        live: frozenset[str], retired: frozenset[str], disjoint: bool) -> None:
    """What the guards above assert, over a live set that has the word back."""

    assert (not live & retired) is disjoint
