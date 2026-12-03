"""The one screen an operator sees, and what looking at it does not do (#99).

The model catalog, the import stages and four of the five confirmations left
with the local model path (ADR-0016). What remains: the profile and the
provider as separate facts, the resources shown and never asked, the one
confirmation with its own transition, and a page that changes nothing by
being read.
"""

from __future__ import annotations

import ast
import json
import pathlib

import pytest

from azazel_nexus import operator_view
from azazel_nexus.mio_profile import MioProfile
from azazel_nexus.operator_view import (
    NOMINAL_CLASS_GIB,
    PROVIDER_REASON,
    PROVIDER_REASON_CODES,
    STATUS_SENTENCE,
    Confirmation,
    NodeResources,
    Operation,
    ProviderState,
    ViewFacts,
    build_view,
    possibilities,
)
from azazel_nexus.resource_profile import ResourceProfile


def some_resources(usable_mib=16384):
    return NodeResources(
        usable_mib=usable_mib, disk_total_mib=512_000, disk_free_mib=400_000
    )


def facts(**overrides) -> ViewFacts:
    base = {
        "profile": MioProfile.CORE,
        "reserve_measured": False,
        "resources": some_resources(),
    }
    base.update(overrides)
    return ViewFacts(**base)


# -- after installation ----------------------------------------------------


def test_a_node_straight_out_of_installation_shows_core() -> None:
    view = build_view(facts())
    row = [r for r in view.section("cognition").rows if r["axis"] == "mio_profile"][0]
    assert row["value"] == MioProfile.CORE.value
    assert view.status_sentence == STATUS_SENTENCE


def test_the_screen_has_no_model_section() -> None:
    view = build_view(facts())
    assert [section.key for section in view.sections] == ["cognition", "resources"]
    assert not hasattr(operator_view, "gather_facts")
    assert not hasattr(operator_view, "AdmissionFacts")


# -- resources are shown, not asked, and never an admission input ----------


def test_resources_are_displayed_read_only() -> None:
    view = build_view(facts(resources=some_resources(usable_mib=16384)))
    rows = {r["axis"]: r for r in view.section("resources").rows if "axis" in r}
    assert rows["usable_memory_mib"]["value"] == 16384
    assert rows["resource_profile"]["value"] == ResourceProfile.LITE.value
    assert rows["disk_total_mib"]["value"] == 512_000
    assert rows["disk_free_mib"]["value"] == 400_000
    assert "never evidence that a capability fits" in rows["resource_profile"]["reason"]


def test_the_classes_are_shown_as_possibilities_and_nothing_is_chosen() -> None:
    view = build_view(facts(resources=some_resources(usable_mib=16384)))
    shown = [r for r in view.section("resources").rows if "nominal_gib" in r]
    assert [r["nominal_gib"] for r in shown] == list(NOMINAL_CLASS_GIB)
    assert [r["is_this_node"] for r in shown] == [False, True, False]
    for row in shown:
        assert "nothing is chosen or started" in row["note"]
    assert all("model" not in r for r in shown)


def test_the_possibilities_come_from_the_selector_not_a_second_copy() -> None:
    from azazel_nexus.resource_profile import select_profile

    for possibility in possibilities(some_resources()):
        assert possibility.profile is select_profile(possibility.nominal_gib * 1024)


def test_a_node_whose_memory_could_not_be_read_shows_no_profile() -> None:
    view = build_view(facts(resources=NodeResources(None, None, None)))
    rows = {r["axis"]: r for r in view.section("resources").rows if "axis" in r}
    assert rows["resource_profile"]["value"] is None
    assert all(r["is_this_node"] is False
               for r in view.section("resources").rows if "nominal_gib" in r)


# -- the provider: none in this build --------------------------------------


@pytest.mark.parametrize("profile", list(MioProfile))
@pytest.mark.parametrize("measured", [None, False, True])
def test_no_profile_or_reserve_shows_a_provider(profile, measured) -> None:
    view = build_view(facts(profile=profile, reserve_measured=measured))
    row = [r for r in view.section("cognition").rows if r["axis"] == "provider_state"][0]
    assert row["value"] == ProviderState.UNAVAILABLE.value
    assert row["reason"] == PROVIDER_REASON
    assert row["reason_codes"] == ["no_provider_in_build"]
    assert set(row["reason_codes"]) <= PROVIDER_REASON_CODES
    assert view.status_sentence == STATUS_SENTENCE
    document = json.dumps(view.as_document())
    assert '"functional"' not in document and "remote" not in document


def test_the_provider_vocabulary_is_one_word() -> None:
    assert [state.value for state in ProviderState] == ["unavailable"]


def test_an_unread_profile_is_said_and_never_absent() -> None:
    view = build_view(facts(profile=None, reserve_measured=None))
    rows = {r["axis"]: r for r in view.section("cognition").rows}
    assert rows["mio_profile"]["value"] is None
    assert rows["mio_profile"]["reason_code"] == "not_read"
    assert "absent" not in json.dumps(view.as_document())


# -- the one confirmation --------------------------------------------------


def test_the_profile_is_the_one_confirmation_with_its_own_transition() -> None:
    assert [c.value for c in Confirmation] == ["profile"]
    view = build_view(facts())
    [operation] = view.operations
    assert operation.confirmation is Confirmation.PROFILE
    assert operation.available is True
    assert operation.transition == "mio.profile.commissioned"
    assert operation.reason.strip()


def test_an_operation_cannot_be_built_without_a_reason() -> None:
    with pytest.raises(ValueError):
        Operation(confirmation=Confirmation.PROFILE, available=False, reason="  ")


# -- reading the screen does nothing ---------------------------------------


def test_the_view_module_performs_no_io_at_all() -> None:
    tree = ast.parse(pathlib.Path(operator_view.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node_ in ast.walk(tree):
        if isinstance(node_, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node_.names)
        elif isinstance(node_, ast.ImportFrom) and node_.module and node_.level == 0:
            imported.add(node_.module.split(".")[0])
    assert imported & {
        "os", "pathlib", "shutil", "subprocess", "socket", "ssl", "http",
        "urllib", "requests", "httpx", "hashlib", "tempfile", "sqlite3",
    } == set(), sorted(imported)
    called = {
        n.func.id for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }
    assert "open" not in called and "exec" not in called and "eval" not in called


def test_no_state_of_this_screen_moves_the_edge_answer() -> None:
    from azazel_nexus.edge_package import inspect as inspect_edge

    root = pathlib.Path("/nonexistent-edge-core-for-operator-view")

    def edge_answer():
        answer = inspect_edge(root)
        return (answer.ready, answer.presence.value, answer.state().ready)

    baseline = edge_answer()
    assert baseline == (False, "absent", False)
    for profile in MioProfile:
        for measured in (None, False, True):
            json.dumps(build_view(facts(profile=profile, reserve_measured=measured)).as_document())
            assert edge_answer() == baseline


def test_the_screen_offers_no_verb_that_acts() -> None:
    source = pathlib.Path(operator_view.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    names = {
        n.name for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert not any(
        name.lstrip("_").startswith(
            ("admit", "activate", "enforce", "lease", "launch", "spawn", "import", "fetch")
        )
        for name in names
    ), sorted(names)
    public = {
        n.name for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and not n.name.startswith("_")
    }
    assert public == {"build_view", "possibilities"}, sorted(public)
    assert public <= set(operator_view.__all__)
