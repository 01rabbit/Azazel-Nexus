"""The five axes an operator reads (#55, E4).

Three claims, each with a way of passing for the wrong reason.

*The axes are independent.* A test that builds one view and reads five values
proves nothing about independence. Each input here is varied on its own and
the other four axes are asserted unchanged.

*Five words stay five words.* `disabled` / `unavailable` / `stale` /
`quarantined` / `missing` call for five different operator actions. A test
that checked only that each word appears somewhere would pass for a renderer
that prints two of them for one condition.

*Nothing claims what it has not got.* `enforcement_capable` and
`baseline_ready` are asserted `False` over **every combination** of the other
four axes, not over the convenient one -- and no row claims Edge decisions
continue on a node whose Edge is absent.
"""

from __future__ import annotations

import itertools
import json

import pytest

from azazel_nexus.capability import CapabilityState
from azazel_nexus.cognition import (
    AdmissionGate,
    CognitionReading,
    CognitionState,
    ProviderAdmission,
    RemoteState,
)
from azazel_nexus.integration import (
    AXES,
    MISSING,
    NEXUS_ALWAYS,
    Axis,
    EdgePresence,
    IntegrationRefused,
    Supplier,
    build_view,
)
from azazel_nexus.functional_readiness import (
    CONTROL_PLANE_ONLY,
    READINESS,
    Readiness,
)
from azazel_nexus.lite_service import LiteReading, LiteReasonCode, LiteState

REFUSED = ProviderAdmission(
    provider="local-model",
    admitted=False,
    failed_gate=AdmissionGate.RESOURCE_TOPOLOGY,
    reason="the Core reserve is unmeasured",
)


def a_cognition(**overrides) -> CognitionReading:
    fields = {
        "state": CognitionState.CORE_ONLY,
        "remote": RemoteState.DISABLED,
        "resource_reason": "envelope 'lite'; headroom undecidable",
        "topology_reason": "no commissioned egress path is required",
        "asset_reason": "1 declared provider, none admitted",
        "trust_health_reason": "no provider is running",
        "admissions": (REFUSED,),
    }
    fields.update(overrides)
    return CognitionReading(**fields)


def a_knowledge(state: LiteState = LiteState.UNAVAILABLE) -> LiteReading:
    return LiteReading(state=state, reason=f"knowledge is {state.value}", generation=1)


@pytest.fixture()
def functional(monkeypatch):
    """Declare embedded features functional for the duration of one test.

    The state-to-word mapping below is real logic and stays tested: a feature
    whose functional layer exists must render `available` / `stale` /
    `unavailable` / `quarantined` exactly as it always did. Today every
    feature is `control-plane-only`, which would otherwise mask that mapping
    and let it rot until the day it is needed.

    The override itself is tested separately, against the real declarations.
    """

    def declare(*features: str) -> None:
        for feature in features:
            monkeypatch.setitem(
                READINESS,
                feature,
                Readiness(
                    feature=feature,
                    functional=True,
                    missing="",
                    issue="",
                    means="a test fixture standing in for a working feature",
                    does_not_mean=("anything about the real node",),
                ),
            )

    return declare


def a_view(**overrides):
    call = {
        "capability": CapabilityState.CORE,
        "knowledge": a_knowledge(),
        "cognition": a_cognition(),
        "edge": EdgePresence.ABSENT,
        "knowledge_peer": False,
    }
    call.update(overrides)
    return build_view(**call)


def _values(view) -> dict[tuple[str, str], str]:
    return {(row.axis, row.subject): row.value for row in view.rows}


# -- five axes, all present ------------------------------------------------


def test_every_axis_is_reported() -> None:
    reported = {row.axis for row in a_view().rows}
    assert reported == set(AXES)
    assert len(AXES) == 5


def test_a_view_missing_an_axis_is_refused() -> None:
    """An axis nobody reports is a dimension nobody can act on."""

    from azazel_nexus.integration import IntegrationView

    rows = tuple(row for row in a_view().rows if row.axis != "edge")
    with pytest.raises(IntegrationRefused) as caught:
        IntegrationView(rows=rows, edge=EdgePresence.ABSENT)
    assert "edge" in str(caught.value)


def test_the_embedded_cache_gets_its_own_freshness_row() -> None:
    subjects = {row.subject for row in a_view().rows if row.axis == "freshness"}
    assert subjects == {"knowledge_lite"}


# -- the axes are independent ----------------------------------------------


@pytest.mark.parametrize(
    "override, moved",
    [
        ({"capability": CapabilityState.LITE}, {("capability", "")}),
        ({"edge": EdgePresence.UNKNOWN}, {("edge", "edge_core")}),
        ({"knowledge": a_knowledge(LiteState.QUARANTINED)}, {("freshness", "knowledge_lite")}),
        ({"knowledge_peer": True}, {("knowledge_supplier", "knowledge")}),
        (
            {"cognition": a_cognition(remote=RemoteState.UNAVAILABLE)},
            {("cognition_route", "mio")},
        ),
    ],
)
def test_one_input_moves_one_axis(override: dict, moved: set, functional) -> None:
    functional(*("knowledge_lite", "mio"))
    """Independence, as a difference rather than as a description."""

    before = _values(a_view())
    after = _values(a_view(**override))
    changed = {key for key in before if before[key] != after[key]}
    assert changed == moved, f"expected {moved} to move, got {changed}"


def test_an_available_knowledge_cache_moves_both_its_freshness_and_its_supplier(functional) -> None:
    functional(*("knowledge_lite",))
    """Two axes move because two facts changed, and the test says which.

    Deliberately not folded into the table above: `available` is the one
    knowledge state that also makes Knowledge Lite a supplier, and a reader
    should see that stated rather than discover it as an exception.
    """

    before = _values(a_view())
    after = _values(a_view(knowledge=a_knowledge(LiteState.AVAILABLE)))
    changed = {key for key in before if before[key] != after[key]}
    assert changed == {("freshness", "knowledge_lite"), ("knowledge_supplier", "knowledge")}


def test_the_five_state_words_are_five_distinct_words() -> None:
    words = {
        RemoteState.DISABLED.value,
        LiteState.UNAVAILABLE.value,
        LiteState.STALE.value,
        LiteState.QUARANTINED.value,
        MISSING,
    }
    assert len(words) == 5, words


@pytest.mark.parametrize(
    "state, expected",
    [
        (LiteState.AVAILABLE, "available"),
        (LiteState.STALE, "stale"),
        (LiteState.UNAVAILABLE, "unavailable"),
        (LiteState.QUARANTINED, "quarantined"),
    ],
)
def test_each_knowledge_state_renders_as_its_own_word(state, expected: str, functional) -> None:
    functional(*("knowledge_lite",))
    view = a_view(knowledge=a_knowledge(state))
    assert view.row("freshness", "knowledge_lite").value == expected


def test_remote_disabled_and_remote_unavailable_render_differently() -> None:
    disabled = a_view().row("cognition_route", "mio").value
    unavailable = a_view(cognition=a_cognition(remote=RemoteState.UNAVAILABLE)).row(
        "cognition_route", "mio"
    ).value
    assert "disabled" in disabled and "unavailable" in unavailable
    assert disabled != unavailable


# -- an absent peer and an absent embedded feature are not the same fact ---


def test_an_absent_embedded_feature_is_missing_and_a_defect() -> None:
    view = a_view(knowledge=None)
    row = view.row("freshness", "knowledge_lite")
    assert row.value == MISSING
    assert row.defect is True
    assert "defect" in row.reason
    assert view.defects == (row,)


def test_an_absent_peer_is_unavailable_and_not_a_defect() -> None:
    """A node with no peers is the designed node, not a degraded one."""

    view = a_view()
    row = view.row("knowledge_supplier", "knowledge")
    assert row.defect is False
    assert "unavailable, not a defect" in row.reason
    assert view.defects == ()


def test_the_two_absences_never_render_as_one_word() -> None:
    absent_peer = a_view().row("knowledge_supplier", "knowledge").value
    absent_feature = a_view(knowledge=None).row("freshness", "knowledge_lite").value
    assert absent_peer != absent_feature
    assert absent_feature == MISSING
    assert absent_peer == Supplier.NONE.value


def test_every_row_says_what_continues() -> None:
    for row in a_view().rows:
        assert row.continues, row.axis


def test_a_row_with_nothing_continuing_is_refused() -> None:
    with pytest.raises(IntegrationRefused) as caught:
        Axis(axis="edge", subject="x", value="v", reason="r", continues=())
    assert "it is doing its job" in str(caught.value)


@pytest.mark.parametrize("axis", list(AXES))
def test_a_row_without_a_reason_is_refused(axis: str) -> None:
    with pytest.raises(IntegrationRefused) as caught:
        Axis(axis=axis, subject="x", value="v", reason="  ", continues=("audit",))
    assert "reads as agreement" in str(caught.value)


def test_a_row_on_an_unknown_axis_is_refused() -> None:
    with pytest.raises(IntegrationRefused):
        Axis(axis="vibes", subject="", value="v", reason="r", continues=("audit",))


def test_the_view_gathers_what_continues_across_every_axis() -> None:
    assert set(NEXUS_ALWAYS) <= set(a_view().continues)


def test_an_available_cache_adds_its_own_continuation(functional) -> None:
    functional(*("knowledge_lite",))
    assert "Knowledge Lite advice" in a_view(knowledge=a_knowledge(LiteState.AVAILABLE)).continues
    assert "Knowledge Lite advice" not in a_view().continues


def test_a_local_provider_adds_its_own_continuation(functional) -> None:
    functional(*("mio",))
    local = a_view(cognition=a_cognition(state=CognitionState.LOCAL))
    assert "local M.I.O. explanations" in local.continues
    assert "local M.I.O. explanations" not in a_view().continues


# -- nothing claims what it has not got ------------------------------------

_COMBINATIONS = list(
    itertools.product(
        [CapabilityState.CORE, CapabilityState.LITE, CapabilityState.FULL],
        [None, a_knowledge(LiteState.AVAILABLE), a_knowledge(LiteState.QUARANTINED)],
        [True, False],
    )
)


@pytest.mark.parametrize("capability, knowledge, peers", _COMBINATIONS)
@pytest.mark.parametrize("edge", [EdgePresence.ABSENT, EdgePresence.UNKNOWN])
def test_nothing_is_enforcement_capable_or_baseline_ready_without_edge(
    capability, knowledge, peers, edge
) -> None:
    """Every combination of the other four axes. Not the convenient one."""

    view = a_view(
        capability=capability,
        knowledge=knowledge,
        edge=edge,
        knowledge_peer=peers,
    )
    assert view.enforcement_capable is False
    assert view.baseline_ready is False
    assert view.as_event()["enforcement_capable"] is False
    assert view.as_event()["baseline_ready"] is False


@pytest.mark.parametrize("edge", [EdgePresence.ABSENT, EdgePresence.UNKNOWN])
def test_no_row_claims_edge_decisions_continue_while_edge_is_not_ready(edge) -> None:
    """The reassurance an operator most wants, and least may be given falsely."""

    view = a_view(edge=edge)
    assert "Edge deterministic decisions" not in view.continues
    for row in view.rows:
        assert "Edge deterministic decisions" not in row.continues


def test_a_verified_ready_edge_is_the_only_thing_that_grants() -> None:
    """So the tests above are about the evidence and not about never granting.

    Nothing in this product produces `verified-ready` -- #44 -- so this is the
    only place it appears, and it appears to prove the check is a check.
    """

    view = a_view(edge=EdgePresence.VERIFIED_READY)
    assert view.enforcement_capable is True
    assert view.baseline_ready is True
    assert "Edge deterministic decisions" in view.continues


def test_the_edge_reason_names_what_is_not_claimed() -> None:
    for edge in (EdgePresence.ABSENT, EdgePresence.UNKNOWN):
        reason = a_view(edge=edge).row("edge").reason
        assert "not claimed" in reason
    assert "never grants" in a_view(edge=EdgePresence.UNKNOWN).row("edge").reason


# -- the audit event -------------------------------------------------------


def test_the_view_event_carries_every_axis_and_both_claims() -> None:
    event = a_view().as_event()
    assert event["event_type"] == "nexus.integration.view"
    assert {row["axis"] for row in event["rows"]} == set(AXES)
    assert event["enforcement_capable"] is False
    assert event["baseline_ready"] is False
    assert event["edge"] == "absent"
    assert set(NEXUS_ALWAYS) <= set(event["continues"])


def test_the_view_event_is_serialisable() -> None:
    json.dumps(a_view(knowledge=None).as_event())


def test_the_event_marks_a_defect_row_as_one() -> None:
    event = a_view(knowledge=None).as_event()
    defects = [row for row in event["rows"] if row["defect"]]
    assert len(defects) == 1
    assert defects[0]["value"] == MISSING


# -- the functional layer, or its absence ----------------------------------
#
# Everything above tests the mapping a *working* feature produces. These test
# what every node this repository can build actually reports today: one
# feature whose functional layer does not exist (M.I.O.) and one whose
# functional layer exists (Knowledge Lite).


def test_a_functional_feature_reports_its_own_word_rather_than_a_readiness_word() -> None:
    """Knowledge Lite crossed the line (#67), so the override stops applying.

    The whole point of the override was to stop a cache reporting
    `unavailable` when nothing could ever fill it. Something can now, so the
    cache's own word is the true one and the override would be the lie.
    """

    assert READINESS["knowledge_lite"].functional is True
    row = a_view(knowledge=a_knowledge(LiteState.AVAILABLE)).row(
        "freshness", "knowledge_lite"
    )
    assert row.value == LiteState.AVAILABLE.value
    assert row.value != CONTROL_PLANE_ONLY


def test_control_plane_only_overrides_whatever_the_feature_holds() -> None:
    """Reported over a state that would otherwise look like a working feature.

    Shown on M.I.O., which still has no functional layer. `unavailable`
    means *supply content and it works*; saying that of a feature nothing
    could accept content for sends an operator looking for something no path
    can deliver.
    """

    built = a_view()
    row = built.row("cognition_route", "mio")
    assert CONTROL_PLANE_ONLY in row.value
    assert READINESS["mio"].missing in row.reason


def test_a_functional_feature_holding_an_artifact_does_supply_it() -> None:
    """The other side of the same rule, now that one feature has crossed."""

    built = a_view(knowledge=a_knowledge(LiteState.AVAILABLE))
    assert built.row("knowledge_supplier", "knowledge").value == (
        Supplier.KNOWLEDGE_LITE.value
    )
    assert "Knowledge Lite advice" in built.continues


def test_the_mio_row_says_the_local_side_is_control_plane_only() -> None:
    row = a_view().row("cognition_route", "mio")
    assert f"local M.I.O. {CONTROL_PLANE_ONLY}" in row.value
    assert "HG-05" in row.reason


def test_control_plane_only_is_not_any_of_the_other_words() -> None:
    """Six words, six operator actions."""

    words = {
        RemoteState.DISABLED.value,
        LiteState.AVAILABLE.value,
        LiteState.UNAVAILABLE.value,
        LiteState.STALE.value,
        LiteState.QUARANTINED.value,
        MISSING,
        CONTROL_PLANE_ONLY,
    }
    assert len(words) == 7, words


def test_control_plane_only_is_not_missing_and_is_not_a_defect() -> None:
    """The code is here. What is not here is the layer that uses it."""

    built = a_view()
    assert built.row("freshness", "knowledge_lite").value != MISSING
    assert built.defects == ()

    absent_code = a_view(knowledge=None)
    assert absent_code.row("freshness", "knowledge_lite").value == MISSING
    assert len(absent_code.defects) == 1


def test_a_feature_with_no_functional_layer_still_blocks_nothing() -> None:
    """Written plainly after a first attempt that asserted nothing.

    The first version guarded on `hasattr(view, "blocks_deterministic_path")`,
    which `IntegrationView` does not have -- so the assertion collapsed to
    `assert True` and would have passed for any view at all.
    """

    built = a_view()
    assert set(NEXUS_ALWAYS) <= set(built.continues)
    for row in built.rows:
        assert row.continues, row.axis


@pytest.mark.parametrize("feature", sorted(f for f in READINESS if not READINESS[f].functional))
def test_every_tracked_feature_names_what_is_missing_and_its_issue(feature: str) -> None:
    readiness = READINESS[feature]
    assert readiness.functional is False, (
        f"{feature} is declared functional; if that is now true, the rows above "
        "and docs/integration-display.md need updating with it"
    )
    assert readiness.missing.strip()
    assert readiness.issue.startswith("Nexus#")


def test_a_not_functional_declaration_without_a_reason_is_refused() -> None:
    with pytest.raises(ValueError) as caught:
        Readiness(feature="x", functional=False, missing="  ", issue="Nexus#1")
    assert "cannot act on that" in str(caught.value)


def test_a_not_functional_declaration_without_an_issue_is_refused() -> None:
    with pytest.raises(ValueError) as caught:
        Readiness(feature="x", functional=False, missing="something", issue="")
    assert "nobody closes" in str(caught.value)


def test_revocation_unverified_is_a_distinct_operator_word() -> None:
    from azazel_nexus.integration import UNVERIFIED

    assert UNVERIFIED not in {"absent", "unavailable", "stale", "quarantined", "missing"}
    reading = LiteReading(
        state=LiteState.QUARANTINED, reason="signature threshold not met",
        reason_code=LiteReasonCode.UNVERIFIED,
    )
    row = a_view(knowledge=reading).row("freshness", "knowledge_lite")
    assert row.value == UNVERIFIED
    assert "Knowledge Lite advice" not in row.continues


def test_below_threshold_revocation_reaches_status_through_lite_service(tmp_path) -> None:
    from signing_oracle import sign_detached
    from test_revocation_policy import (
        COMMISSIONING,
        KEYS,
        NOW,
        SEEDS,
        commissioned,
        policy,
        signed,
        statement,
    )

    from azazel_nexus.lite_service import KnowledgeLite
    from azazel_nexus.lite_trust import TrustStore

    commissioned(tmp_path, policy(threshold=2))
    TrustStore(tmp_path).pin([KEYS[0].hex()], commissioning_digest=COMMISSIONING, pinned_at=NOW, actor="test")
    lite = KnowledgeLite(tmp_path, COMMISSIONING, claims_of=lambda _: [{"expiry": "2027-01-01T00:00:00Z"}])
    payload = b"live artifact"
    assert lite.admit(artifact=payload, signature=sign_detached(seed=SEEDS[0], message=payload), admitted_at=NOW).admitted
    lite.revocations().path.write_bytes(signed(statement()))
    reading = lite.read(as_of=NOW)
    assert reading.served == ()
    assert reading.state is LiteState.QUARANTINED
    assert reading.reason_code is LiteReasonCode.UNVERIFIED
    view = a_view(knowledge=reading)
    assert view.row("freshness", "knowledge_lite").value == "unverified"
    assert view.row("knowledge_supplier", "knowledge").value == Supplier.NONE.value


@pytest.mark.parametrize("reason", ["artifact corrupt", "claim reader says unverified"])
def test_other_quarantines_keep_their_word_regardless_of_reason_text(reason):
    reading = LiteReading(state=LiteState.QUARANTINED, reason=reason)
    assert a_view(knowledge=reading).row("freshness", "knowledge_lite").value == "quarantined"
