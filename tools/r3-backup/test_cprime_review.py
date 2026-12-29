from pathlib import Path

import pytest

from azazel_nexus.edge_issuer import EdgeFloor, encode_floor, IssuerRefused
from azazel_r3_backup_review import Blocked
from test_recovery_points import fixture as recovery_fixture, COMMIT, VERSIONS, UNITS
import cprime_review as gate


def fixture():
    points = recovery_fixture()
    for point in points:
        point["revoked"] = frozenset({"fixture-revocation"})
    return points


def test_boundary():
    ok = dict.fromkeys(gate.GUARDS, True)
    web = Path("packaging/decoy/edge-redirect-policy.yaml").read_bytes()
    reader = (gate.EMBEDDED, web, gate.IMAGE)
    core = "azazel-edge-gateway.service"
    gate.review_boundary(ok, {core: reader}, [core], web)
    for key in ok:
        with pytest.raises(Blocked):
            gate.review_boundary({**ok, key: False}, {core: reader}, [core], web)
    for bad in ({}, {"azazel-edge-enforce.service": reader},
                {core: reader, "azazel-edge-enforce.service": reader},
                {core: (gate.WEB, b"legacy", gate.IMAGE)},
                {core: (gate.WEB, web, "old")}):
        with pytest.raises(Blocked):
            gate.review_boundary(ok, bad, [core], web)


def test_floor_and_audit():
    old = encode_floor(EdgeFloor("0.2.3", gate.OLD))
    new = encode_floor(EdgeFloor("0.2.4", gate.NEW))
    heads = dict(zip(gate.POINTS, [(2, "2"), (3, "3"), (4, "4")]))
    args = dict(independent_heads=heads, expected_units=UNITS, previous_commit=COMMIT,
                previous_versions=VERSIONS, compatible=True)
    trust = fixture()[0]
    before_heads = dict.fromkeys(gate.POINTS[:2], (2, "2"))
    trusted = dict(first_trust=trust, current_trust=trust, independent_heads=before_heads)
    gate.before_restore(old, old, **trusted, prefix_verified=True, containment=True)
    for floor, prefix, safe in [(new, True, True),(old, False, True),(old, True, False)]:
        with pytest.raises(Blocked):
            gate.before_restore(old, floor, **trusted, prefix_verified=prefix, containment=safe)
    with pytest.raises(IssuerRefused):
        gate.before_restore(old, b"{}", **trusted, prefix_verified=True, containment=True)
    assert gate.review_recovery([old]*3, fixture(), **args) == (2,3,4)
    with pytest.raises(Blocked):
        gate.review_recovery([old,new,old], fixture(), **args)
    for key, value in [("sequence", 0), ("event_hash", "other"), ("verified", False)]:
        damaged = fixture()
        damaged[1][key] = value
        with pytest.raises(Blocked):
            gate.review_recovery([old]*3, damaged, **args)

    for label in gate.POINTS:
        for bad in ({}, {**heads, label: (5, "5")}, {**heads, label: (True, "1")}):
            with pytest.raises(Blocked):
                gate.review_recovery([old]*3, fixture(), **{**args, "independent_heads": bad})

    for field in gate.RANKS:
        advanced = {**trust, "ranks": {**trust["ranks"], field: 1}}
        with pytest.raises(Blocked, match="forward repair"):
            gate.before_restore(old, old, first_trust=trust, current_trust=advanced, independent_heads=before_heads,
                                prefix_verified=True, containment=True)
    for index in (1, 2):
        points = fixture()
        points[index]["revoked"] = frozenset()
        with pytest.raises(Blocked, match="revocation rollback"):
            gate.review_recovery([old]*3, points, **args)
