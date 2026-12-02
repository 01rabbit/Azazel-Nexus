"""Approval retirement on an explicit operator revocation (stop contract).

A grant records the approval it was made under. Only a freshly loaded trust
snapshot that lists that approval's operator in `revoked` retires it: the
approval-sequence floor goes to approval_seq + 1, so the same approval is
refused for every unit it names, and a retirement interrupted half way is
resumed. The periodic recheck that called the retirement was removed with the
Knowledge Context broker (ADR-0013); the main pass still records the accepted
grant and grants nothing while a retirement is pending.
"""

from __future__ import annotations

import os
from dataclasses import replace
from types import SimpleNamespace

import pytest

from azazel_nexus.activation import CORE_UNITS, UnitState
from azazel_nexus.operator_trust import OperatorTrust
from azazel_nexus_runtime import activated
from azazel_nexus_runtime.activation_retire import (
    ACCEPTED, PENDING, RetireRefused, read_accepted_grant, retire_if_revoked,
    retirement_pending, write_accepted_grant,
)

from test_runtime_activation_pass import NOW, SCOPE, world  # noqa: F401,F811 - fixture


def leaf(world):
    return world.root / "var/lib/azazel/state/activation"


@pytest.fixture
def stage(world):
    outcome = world.run()
    assert outcome.granted
    world.manager.calls.clear()
    return SimpleNamespace(world=world, manager=world.manager)


def revoked_trust(world, who="operator-a"):
    return OperatorTrust(dict(world.trust.public_keys), frozenset({who}))


def tools(world, trust, *, fail_raise=False):
    raise_floor = world.producers().raise_high_water

    def raising(value, *, now, skew_seconds):
        if fail_raise:
            raise RuntimeError("synthetic")
        return raise_floor(value, now=now, skew_seconds=skew_seconds)

    return dict(root=world.root, trust=trust, read_floor=lambda: world.high_water,
                raise_floor=raising, now=NOW, skew_seconds=300)


# -- the record of an accepted grant -------------------------------------------------------


def test_a_grant_records_the_approval_it_was_made_under_before_the_markers(world, monkeypatch):
    seen = []
    original = activated.write_grant_markers

    def watching(units, root):
        seen.append(read_accepted_grant(root))
        return original(units, root)

    monkeypatch.setattr(activated, "write_grant_markers", watching)
    outcome = world.run()
    [record] = seen
    assert record["operator"] == "operator-a" and record["approval_seq"] == 5
    assert record["approval_id"] == "approval-1"
    assert len(record["payload_sha256"]) == 64
    import hashlib
    assert record["payload_sha256"] == hashlib.sha256(world.payload).hexdigest()
    assert record["units"] == sorted(outcome.granted)
    info = (leaf(world) / ACCEPTED).stat()
    assert info.st_mode & 0o777 == 0o600 and info.st_nlink == 1


def test_a_grant_whose_record_cannot_be_written_is_withdrawn(world, monkeypatch):
    def refuse(*_a, **_k):
        raise RetireRefused("synthetic")

    monkeypatch.setattr(activated, "write_accepted_grant", refuse)
    with pytest.raises(RuntimeError, match="accepted approval could not be recorded"):
        world.run()
    assert world.markers() is None
    assert all(world.manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS)


def test_records_that_are_loose_or_inconsistent_are_refused(world):
    world.run()
    path = leaf(world) / ACCEPTED
    path.chmod(0o644)
    with pytest.raises(RetireRefused):
        read_accepted_grant(world.root)
    path.chmod(0o600)
    path.write_text('{"schema":"x"}')
    with pytest.raises(RetireRefused):
        read_accepted_grant(world.root)
    path.write_text("not json")
    with pytest.raises(RetireRefused):
        read_accepted_grant(world.root)


def test_an_approval_sequence_that_cannot_be_advanced_is_refused(world):
    with pytest.raises(RetireRefused):
        write_accepted_grant(world.root, operator="operator-a", approval_seq=2**63 - 1,
                             approval_id="a", payload_sha256="0" * 64, units=[SCOPE[0]])


# -- retirement ------------------------------------------------------------------------------


def test_an_explicitly_revoked_operator_retires_the_approval(stage):
    world = stage.world
    assert retire_if_revoked(**tools(world, revoked_trust(world))) == "retired"
    assert world.high_water.approval_seq == 6  # accepted 5 + 1
    assert world.high_water.security_epoch == 2 and world.high_water.generation == 1
    assert not (leaf(world) / ACCEPTED).exists() and not retirement_pending(world.root)
    # The same approval is refused afterwards for every unit it names.
    for unit in CORE_UNITS:
        stage.manager.mask(unit.name)
    outcome = world.run()
    assert outcome.granted == ()


def test_nothing_proves_a_revocation_but_an_explicit_entry(stage):
    world = stage.world
    # operator missing from the enrolled keys: refused by the verifier, not retired
    no_keys = OperatorTrust({}, frozenset())
    assert retire_if_revoked(**tools(world, no_keys)) == "none"
    # another operator revoked
    assert retire_if_revoked(**tools(world, revoked_trust(world, "operator-b"))) == "none"
    assert world.high_water.approval_seq == 5 and (leaf(world) / ACCEPTED).exists()


def test_an_interrupted_retirement_is_resumed_and_blocks_grants_meanwhile(stage):
    world = stage.world
    with pytest.raises(RetireRefused):
        retire_if_revoked(**tools(world, revoked_trust(world), fail_raise=True))
    assert retirement_pending(world.root) and world.high_water.approval_seq == 5
    assert (leaf(world) / PENDING).stat().st_mode & 0o777 == 0o600
    # the next main pass finishes it first, even when the trust no longer names
    # the operator, and grants nothing: the floor now refuses approval 5
    for unit in CORE_UNITS:
        stage.manager.mask(unit.name)
    world.trust = OperatorTrust(dict(world.trust.public_keys))
    assert world.run().granted == ()
    assert world.high_water.approval_seq == 6 and not retirement_pending(world.root)
    assert not (leaf(world) / ACCEPTED).exists()
    [retired] = [e for e in world.events() if e["event_type"] == "activation.approval_retired"]
    assert retired["outcome"] == "resumed" and retired["high_water"]["approval_seq"] == 6


def test_a_floor_that_is_not_confirmed_is_not_a_retirement(stage):
    world = stage.world
    kwargs = tools(world, revoked_trust(world))
    kwargs["raise_floor"] = lambda value, *, now, skew_seconds: value  # raises nothing
    with pytest.raises(RetireRefused, match="not confirmed"):
        retire_if_revoked(**kwargs)
    assert retirement_pending(world.root)


def test_a_floor_already_above_the_target_is_kept(stage):
    world = stage.world
    world.high_water = replace(world.high_water, approval_seq=9)
    assert retire_if_revoked(**tools(world, revoked_trust(world))) == "retired"
    assert world.high_water.approval_seq == 9


def test_without_a_record_there_is_nothing_to_retire(world):
    assert retire_if_revoked(**tools(world, revoked_trust(world))) == "none"


# -- the main pass retires (ADR-0013: the recheck that did this was removed) --------------


def _mask_all(world):
    for unit in CORE_UNITS:
        world.manager.mask(unit.name)


def _retired_events(world):
    return [e for e in world.events() if e["event_type"] == "activation.approval_retired"]


def test_revoke_retire_reenrol_the_old_approval_stays_refused_and_a_new_one_grants(
        world, monkeypatch):
    """Approval N grants; its operator is revoked; the next pass refuses, retires N
    and records the raised floor; the operator is enrolled again with the same key;
    N is still refused; a new approval above the floor grants."""
    from azazel_nexus_runtime import activation_cli as cli

    assert world.run().granted  # approval 5 (N)
    assert read_accepted_grant(world.root)["approval_seq"] == 5

    # revoked: refused, and retired persistently
    world.trust = revoked_trust(world)
    _mask_all(world)
    assert world.run().granted == ()
    assert world.high_water.approval_seq == 6
    [retired] = _retired_events(world)
    assert retired["outcome"] == "retired" and retired["high_water"]["approval_seq"] == 6
    assert read_accepted_grant(world.root) is None and not retirement_pending(world.root)
    # the ledger alone carries the floor: a recovery never goes below it
    assert "activation.approval_retired" in cli.FLOOR_EVENTS
    monkeypatch.setattr(cli, "_ROOT", world.root)
    monkeypatch.setattr(cli, "_OWNER", os.getuid())
    assert cli._ledger_history()[1][1] >= 6

    # enrolled again, same key, not revoked: N is still refused
    world.trust = OperatorTrust(dict(world.trust.public_keys))
    _mask_all(world)
    assert world.run().granted == ()
    assert len(_retired_events(world)) == 1  # nothing more to retire
    assert world.high_water.approval_seq == 6

    # a new approval N+1 (at the floor, which the pass admits) grants again
    world.sign(approval_seq=6, approval_id="approval-2")
    _mask_all(world)
    assert world.run().granted
    assert read_accepted_grant(world.root)["approval_seq"] == 6


def test_a_trust_that_cannot_be_read_retires_nothing(world):
    assert world.run().granted
    world.trust = revoked_trust(world)
    _mask_all(world)

    def unreadable():
        raise RuntimeError("synthetic")

    assert world.run(operator_trust=unreadable).granted == ()  # the approval check refuses
    assert _retired_events(world) == [] and world.high_water.approval_seq == 5
    assert read_accepted_grant(world.root)["approval_seq"] == 5


def test_a_retirement_that_fails_is_recorded_and_withholds_until_finished(world):
    assert world.run().granted
    world.trust = revoked_trust(world)
    _mask_all(world)

    def refuse(value, *, now, skew_seconds):
        raise RuntimeError("synthetic")

    assert world.run(raise_high_water=refuse).granted == ()
    kinds = [e["event_type"] for e in world.events()]
    assert "activation.approval_retirement_failed" in kinds
    assert retirement_pending(world.root)
    # re-enrolled before the retirement finished: still nothing is granted, and
    # the next pass that can raise the floor finishes it
    world.trust = OperatorTrust(dict(world.trust.public_keys))
    _mask_all(world)
    assert world.run().granted == ()
    assert not retirement_pending(world.root) and world.high_water.approval_seq == 6
