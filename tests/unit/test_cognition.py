"""The cognition plane: `CORE ONLY`, with a reason per dimension (#5, E2).

There is no AI provider in this build. The remote route left with ADR-0014
(PR3b) and local model inference, with its admission gates, left with
ADR-0016 (PR4). What is left to check is that the reading says `CORE ONLY` on
every profile, keeps its independent reasons, holds no state, blocks nothing
and reaches nowhere.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from azazel_nexus import cognition
from azazel_nexus.cognition import CognitionState, ResourceEvidence, read_cognition
from azazel_nexus.core_reserve import CoreReserve
from azazel_nexus.resource_profile import ResourceProfile


def read(**overrides):
    call = {"profile": ResourceProfile.LITE}
    call.update(overrides)
    return read_cognition(**call)


def test_the_only_state_is_core_only() -> None:
    assert [state.value for state in CognitionState] == ["CORE ONLY"]


@pytest.mark.parametrize("profile", list(ResourceProfile))
def test_every_profile_reads_core_only(profile: ResourceProfile) -> None:
    reading = read(profile=profile)
    assert reading.state is CognitionState.CORE_ONLY
    assert profile.value in reading.resource_reason
    assert "never evidence that a capability fits" in reading.resource_reason
    # Without a measured reserve the reason names the gate (hardware-gates.md HG-05).
    assert "HG-05" in reading.resource_reason


def test_the_admission_machinery_is_gone() -> None:
    for name in ("AdmissionGate", "GATE_ORDER", "LocalModelProvider", "ProviderAdmission",
                 "admit_local_model"):
        assert not hasattr(cognition, name), name


def test_there_is_no_remote_state_and_no_hybrid() -> None:
    names = {state.name for state in CognitionState}
    assert "HYBRID" not in names and "REMOTE" not in names and "LOCAL" not in names
    assert not hasattr(read(), "remote")


def test_the_three_reasons_are_independent_and_none_is_empty() -> None:
    reading = read()
    reasons = (reading.resource_reason, reading.asset_reason, reading.trust_health_reason)
    assert all(reason.strip() for reason in reasons)
    assert len(set(reasons)) == 3


def test_a_measured_reserve_is_reported_and_still_admits_nothing() -> None:
    reserve = CoreReserve(ResourceProfile.LITE, 2000, "test-host", "test-only", 60, 600)
    reading = read(resources=ResourceEvidence(reserve, 15000))
    assert reading.state is CognitionState.CORE_ONLY
    assert "2000 MiB" in reading.resource_reason
    assert "15000 MiB" in reading.resource_reason


def test_an_absent_provider_is_not_an_unhealthy_one() -> None:
    assert "not an unhealthy one" in read().trust_health_reason


def test_a_restart_resumes_at_core_only() -> None:
    """Held by the function holding no state, which is checked directly."""

    assert read().state is read().state is CognitionState.CORE_ONLY
    tree = ast.parse(pathlib.Path(cognition.__file__).read_text(encoding="utf-8"))
    module_bindings = {
        target.id
        for node in tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    mutable = {
        name
        for name in module_bindings
        if not name.startswith("__")
        and isinstance(getattr(cognition, name, None), (list, dict, set))
    }
    assert mutable == set(), f"module-level mutable state would survive a restart: {mutable}"


def test_no_state_blocks_the_deterministic_path() -> None:
    assert read().blocks_deterministic_path() is False


def test_the_module_contains_no_egress_path() -> None:
    tree = ast.parse(pathlib.Path(cognition.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    forbidden = imported & {
        "socket", "ssl", "http", "urllib", "urllib2", "requests", "httpx", "asyncio",
        "subprocess", "os",
    }
    assert forbidden == set(), f"the cognition plane reached for {forbidden}"


def test_the_module_defines_no_verb_that_could_execute() -> None:
    """Advisory means advisory. There is no run, exec, apply or enforce here."""

    tree = ast.parse(pathlib.Path(cognition.__file__).read_text(encoding="utf-8"))
    names = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    acting = {
        name
        for name in names
        if name.lstrip("_").split("_")[0]
        in {"run", "exec", "execute", "apply", "enforce", "invoke", "launch", "send"}
    }
    assert acting == set(), f"the cognition plane defines {acting}"


def test_the_state_event_carries_every_dimension() -> None:
    event = read().as_event()
    assert set(event) == {
        "event_type",
        "state",
        "resource_reason",
        "asset_reason",
        "trust_health_reason",
        "providers",
    }
    assert event["state"] == "CORE ONLY"
    assert event["providers"] == []
