"""The cognition ceiling an operator sets, and what it does not grant (#82).

`docs/mio-route-policy.md` §2. Two things are under test and the second is
the one that would be easy to lose:

*The path an operator takes* -- `CORE` until commissioned, and
`FASTEST_PERMITTED` recommended once the Core reserve is measured.

*A profile grants nothing.* No value of it moves Edge readiness, action
authority, an activation lease, or enforcement.

The remote opt-in, its prerequisites, its withdrawal and the
`remote-disabled` profile left with the remote route (ADR-0014, PR3b).
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from azazel_nexus import mio_profile
REPOSITORY = pathlib.Path(__file__).resolve().parents[2]

from azazel_nexus.mio_profile import (
    OFFERED,
    MioProfile,
    ProfileRefused,
    admits_any_provider,
    profile_in_force,
    profile_rows,
    recommend_profile,
)


# -- the path an operator takes -------------------------------------------


def test_an_uncommissioned_node_is_core_whatever_is_written_down() -> None:
    """"It is in the config" is not a grant.

    The same rule the decoy runtime holds to: a selection no commissioning
    confirmed is a selection nobody approved.
    """

    for selected in MioProfile:
        assert profile_in_force(commissioned=False, selected=selected) is MioProfile.CORE
    assert profile_in_force(commissioned=False, selected=None) is MioProfile.CORE


def test_a_commissioned_node_with_no_selection_is_core() -> None:
    assert profile_in_force(commissioned=True, selected=None) is MioProfile.CORE


def test_a_commissioned_node_operates_under_what_it_selected() -> None:
    """Otherwise the test above would pass by everything being CORE."""

    for selected in MioProfile:
        assert profile_in_force(commissioned=True, selected=selected) is selected


def test_a_measured_reserve_recommends_fastest_permitted() -> None:
    """The standard path for a normal deployment, not an advanced option."""

    recommendation = recommend_profile(reserve_measured=True)
    assert recommendation.profile is MioProfile.FASTEST_PERMITTED
    assert recommendation.blocked_by == ()


def test_an_unmeasured_reserve_recommends_core_not_local_only() -> None:
    """`HG-05` first: no provider of any kind can be admitted.

    Proposing a wider ceiling here would send an operator to configure a model
    that nothing on this node would accept.
    """

    recommendation = recommend_profile(reserve_measured=False)
    assert recommendation.profile is MioProfile.CORE
    assert "HG-05" in recommendation.reason
    assert any("HG-05" in blocker for blocker in recommendation.blocked_by)


def test_the_recommendation_always_says_what_would_widen_it() -> None:
    """A dead end an operator cannot act on is worse than a refusal."""

    for reserve in (True, False):
        recommendation = recommend_profile(reserve_measured=reserve)
        if recommendation.profile is not MioProfile.FASTEST_PERMITTED:
            assert recommendation.blocked_by, recommendation


# -- the remote vocabulary is gone ----------------------------------------


def test_there_are_three_profiles_and_remote_disabled_is_not_one() -> None:
    """`remote-disabled` was retired with the remote route (PR3b).

    The three that stay keep their words, because commissioning records and
    the capability ceiling are read by them.
    """

    assert [p.value for p in MioProfile] == ["core", "local-only", "fastest-permitted"]
    with pytest.raises(ValueError):
        MioProfile("remote-disabled")
    for name in ("RemoteOptIn", "RemotePrerequisite", "Withdrawal", "NO_OPT_IN",
                 "PREREQUISITES", "remote_reachable", "InFlightDisposition",
                 "disposition_on_withdrawal"):
        assert not hasattr(mio_profile, name), name


# -- a profile is a ceiling, not a grant ----------------------------------


def test_the_widest_profile_admits_nothing_by_itself() -> None:
    """`admits_any_provider` is a ceiling. The gates still run afterwards."""

    assert admits_any_provider(MioProfile.FASTEST_PERMITTED) is True
    assert admits_any_provider(MioProfile.CORE) is False
    # And on this build the reserve is unmeasured, so the row says refused
    # even under the widest profile.
    rows = {
        row["axis"]: row["value"]
        for row in profile_rows(profile=MioProfile.FASTEST_PERMITTED, reserve_measured=False)
    }
    assert rows == {"mio_profile": "fastest-permitted", "mio_provider_admission": "refused"}


def test_the_two_status_facts_do_not_collapse_into_one() -> None:
    """A single summary word would send an operator after the wrong thing."""

    rows = profile_rows(profile=MioProfile.FASTEST_PERMITTED, reserve_measured=False)
    assert len({row["axis"] for row in rows}) == 2
    assert all(str(row["reason"]).strip() for row in rows)


# -- nothing here grants authority ----------------------------------------


def test_no_profile_moves_the_edge_answer() -> None:
    """Driven over every profile, not asserted.

    M.I.O. is an advisory plane; the Azazel-Edge arbiter is the sole decider.
    A ceiling on what cognition may be consulted is not a share of that.
    """

    from azazel_nexus.edge_package import inspect as inspect_edge

    def edge_answer(root):
        answer = inspect_edge(root)
        return (answer.ready, answer.presence.value, answer.state().ready)

    root = pathlib.Path("/nonexistent-edge-core-for-mio-profile")
    baseline = edge_answer(root)
    assert baseline == (False, "absent", False), baseline

    for profile in MioProfile:
        for reserve in (True, False):
            profile_in_force(commissioned=True, selected=profile)
            recommend_profile(reserve_measured=reserve)
            profile_rows(profile=profile, reserve_measured=reserve)
            assert edge_answer(root) == baseline, (profile, reserve)


def test_the_module_defines_no_verb_that_could_execute_or_egress() -> None:
    """Advisory means advisory. A ceiling module starts nothing and reaches nowhere."""

    tree = ast.parse(pathlib.Path(mio_profile.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported & {
        "socket", "ssl", "http", "urllib", "requests", "httpx", "asyncio", "subprocess"
    } == set()
    names = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert not any(
        name.startswith(("run", "exec", "apply", "enforce", "launch", "start"))
        for name in names
    ), sorted(names)


# -- commissioning is where a profile is first offered --------------------


def a_commissioning(answer="core", confirmed=True, reserve_measured=False):
    from azazel_nexus.mio_profile import commission_profile

    seen = {}

    def ask(prompt, choices):
        seen["prompt"] = prompt
        seen["choices"] = choices
        return answer

    record = commission_profile(
        ask=ask,
        confirm=lambda _summary: confirmed,
        reserve_measured=reserve_measured,
        operator="operator-1",
        at="2026-09-21T00:00:00Z",
    )
    return record, seen


def test_installation_offers_nothing_and_leaves_core() -> None:
    """A profile is first presented at commissioning, never by the installer.

    Checked against the installer itself rather than asserted: a script that
    wrote a profile would make the node something other than `CORE` before
    anybody was asked.
    """

    installer = (REPOSITORY / "packaging" / "install.sh").read_text(encoding="utf-8")
    for profile in MioProfile:
        if profile is MioProfile.CORE:
            continue
        assert profile.value not in installer, (
            f"the installer mentions {profile.value}; installation leaves CORE "
            "in force and asks nothing"
        )


def test_all_three_profiles_are_offered() -> None:
    """Offering only the recommended one would make the recommendation a decision."""

    _record, seen = a_commissioning()
    assert seen["choices"] == tuple(p.value for p in OFFERED)
    assert set(seen["choices"]) == {p.value for p in MioProfile}


def test_the_narrowest_is_offered_first() -> None:
    """A list that opens with the widest option recommends it by placement."""

    _record, seen = a_commissioning()
    assert seen["choices"][0] == MioProfile.CORE.value
    assert seen["choices"][-1] == MioProfile.FASTEST_PERMITTED.value


def test_the_recommendation_and_its_reason_travel_with_the_question() -> None:
    _record, seen = a_commissioning()
    assert "Recommended: core" in seen["prompt"]
    assert "HG-05" in seen["prompt"]


def test_fastest_permitted_is_recommended_once_the_reserve_is_measured() -> None:
    """The standard path."""

    record, seen = a_commissioning(answer="fastest-permitted", reserve_measured=True)
    assert record.recommended is MioProfile.FASTEST_PERMITTED
    assert record.chosen is MioProfile.FASTEST_PERMITTED
    assert record.overrode_recommendation is False
    assert "Recommended: fastest-permitted" in seen["prompt"]


def test_an_override_that_widens_is_recorded_as_such() -> None:
    """Narrowing is unremarkable; widening is what an audit reader looks for."""

    record, _seen = a_commissioning(answer="fastest-permitted", reserve_measured=False)
    assert record.recommended is MioProfile.CORE
    assert record.overrode_recommendation is True
    assert record.widened is True
    assert record.as_event()["widened"] is True


def test_an_override_that_narrows_is_not_reported_as_widening() -> None:
    record, _seen = a_commissioning(answer="core", reserve_measured=True)
    assert record.recommended is MioProfile.FASTEST_PERMITTED
    assert record.overrode_recommendation is True
    assert record.widened is False


def test_the_record_keeps_both_the_choice_and_the_recommendation() -> None:
    """An operator who took the advice and one who overrode it differ."""

    record, _seen = a_commissioning(answer="fastest-permitted")
    event = record.as_event()
    assert event["chosen"] == "fastest-permitted"
    assert event["recommended"] == "core"
    assert event["recommendation_reason"]
    assert event["operator"] == "operator-1"


def test_an_unconfirmed_commissioning_writes_nothing() -> None:
    with pytest.raises(ProfileRefused) as caught:
        a_commissioning(confirmed=False)
    assert "remains CORE" in str(caught.value)


def test_an_answer_outside_the_offer_is_refused_rather_than_taken() -> None:
    """A profile commissioned by a typo is a ceiling nobody decided on."""

    with pytest.raises(ProfileRefused) as caught:
        a_commissioning(answer="fastest")  # a plausible mistyping
    assert "not a choice" in str(caught.value)


def test_a_commissioning_still_admits_nothing() -> None:
    """Even the widest choice. Every admission gate runs afterwards."""

    record, _seen = a_commissioning(answer="fastest-permitted", reserve_measured=False)
    rows = {
        row["axis"]: row["value"]
        for row in profile_rows(profile=record.chosen, reserve_measured=False)
    }
    assert rows["mio_profile"] == "fastest-permitted"
    assert rows["mio_provider_admission"] == "refused"
