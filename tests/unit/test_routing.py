"""The route vocabulary: one route, the deterministic handoff (#5, E2).

The remote route left with ADR-0014 (PR3b) and the local route with ADR-0016
(PR4). What is left to check is that the vocabulary says so, that an older
build's route words are recognised as retired rather than read as a route,
and that the module stays a vocabulary: no clock, no egress, no verb.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from azazel_nexus import routing as routing_module
from azazel_nexus.routing import RETIRED_ROUTE_WORDS, ROUTE_ORDER, Route


def test_the_only_route_is_the_deterministic_handoff() -> None:
    assert [route.value for route in Route] == ["deterministic handoff"]
    assert ROUTE_ORDER == (Route.DETERMINISTIC_HANDOFF,)


@pytest.mark.parametrize("word", ["local", "remote"])
def test_an_older_build_s_route_word_is_retired_not_a_route(word: str) -> None:
    assert word in RETIRED_ROUTE_WORDS
    with pytest.raises(ValueError):
        Route(word)


def test_no_retired_word_is_a_current_route() -> None:
    assert not RETIRED_ROUTE_WORDS & {route.value for route in Route}


def test_the_provider_era_machinery_is_gone() -> None:
    """Selection between AI routes, budgets and the fallback table described
    how a request moved between routes; with one route there is nowhere to
    move, and the names must not come back as dead code."""

    for name in ("select_route", "RequestEnvelope", "Budgets", "FALLBACKS",
                 "fallback_for", "FallbackTrigger", "SHEDDING_ORDER",
                 "PROTECTED_FROM_SHEDDING"):
        assert not hasattr(routing_module, name), name


def test_the_module_reads_no_clock_and_has_no_egress_path() -> None:
    tree = ast.parse(pathlib.Path(routing_module.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported & {
        "socket", "ssl", "http", "urllib", "requests", "httpx", "subprocess",
        "time", "random", "secrets", "uuid", "os",
    } == set()


def test_the_module_defines_no_verb_that_could_execute() -> None:
    tree = ast.parse(pathlib.Path(routing_module.__file__).read_text(encoding="utf-8"))
    names = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert names == set(), f"the routing vocabulary defines {names}"
