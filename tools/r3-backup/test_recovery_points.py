"""Synthetic R3 checkpoint tests without mounts, subprocesses or file access."""
import io
import unittest
from unittest.mock import patch

import recovery_points as p
from azazel_r3_backup_review import Blocked
from test_r3 import encode, rows


COMMIT = "a" * 40
VERSIONS = {"azazel-nexus": "fixture", "azazel-nexus-runtime": "fixture"}
UNITS = ["example.service", "azazel-edge-probed.service"]


def fixture():
    result = []
    for index, point in enumerate(p.POINTS):
        size = index + 2
        items = rows(size)
        result.append(dict(point=point, boot=str(index), commit=COMMIT, versions=VERSIONS.copy(),
                           verified=True, sequence=size, event_hash=str(size),
                           ranks=dict.fromkeys(p.RANKS, index),
                           segments=[io.BytesIO(encode(items[:1])), io.BytesIO(encode(items[1:]))]))
    result[1]["commit"] = "b" * 40
    result[2].update(activation=True, gateway="ready", granted={
        UNITS[0]: dict(active="active"),
        UNITS[1]: dict(active="inactive", result="success", boot="2")})
    return result


def review(points, **kwargs):
    args = dict(expected_units=UNITS, previous_commit=COMMIT, previous_versions=VERSIONS,
                compatible=True)
    args.update(kwargs)
    return p.review_points(points, **args)


class Points(unittest.TestCase):
    def test_complete(self):
        self.assertEqual(review(fixture()), (2, 3, 4))

    def test_quiet_intervals_and_different_rotations(self):
        points = fixture()
        for point in points[1:]:
            point.update(sequence=2, event_hash="2", segments=[io.BytesIO(encode(rows(2)))])
        self.assertEqual(review(points), (2, 2, 2))

    def test_each_floor_at_each_transition(self):
        for name in p.RANKS:
            for index in (0, 1):
                points = fixture()
                points[index]["ranks"][name] = 2
                points[index + 1]["ranks"][name] = 1
                with self.subTest(rank=name, transition=index), self.assertRaisesRegex(Blocked, "rollback"):
                    review(points)

    def test_missing_or_boolean_rank(self):
        for invalid in (True, -1, None):
            points = fixture()
            points[1]["ranks"]["generation"] = invalid
            with self.assertRaisesRegex(Blocked, "ranks"):
                review(points)

    def test_changed_history_same_head(self):
        for i in (1, 2):
            points = fixture()
            items = rows(i + 2)
            items[0]["event"] = {"changed": True}
            points[i]["segments"] = [io.BytesIO(encode(items))]
            with self.assertRaisesRegex(Blocked, "prefix"):
                review(points)

    def test_truncation(self):
        points = fixture()
        points[-1].update(segments=[io.BytesIO(encode(rows(2)))], sequence=2, event_hash="2")
        with self.assertRaisesRegex(Blocked, "missing audit"):
            review(points)

    def test_bad_link_at_rotation(self):
        points = fixture()
        items = rows(3)
        items[1]["previous_hash"] = "wrong"
        points[1]["segments"][1] = io.BytesIO(encode(items[1:]))
        with self.assertRaisesRegex(Blocked, "link"):
            review(points)

    def test_ambiguous_or_unfinished_json(self):
        for data in (b'{"sequence":1,"sequence":2}\n', b'{"x":NaN}\n', b'{}', b'\xff\n'):
            points = fixture()
            points[0]["segments"] = [io.BytesIO(data)]
            with self.assertRaises(Blocked):
                review(points)

    def test_read_bound(self):
        with patch.object(p, "MAX_ROW", 15), self.assertRaisesRegex(Blocked, "oversized"):
            review(fixture())

    def test_every_point_needs_verified_matching_head(self):
        for index in range(3):
            for key, bad in (("verified", 1), ("sequence", 80), ("event_hash", "stale")):
                points = fixture()
                points[index][key] = bad
                with self.subTest(index=index, key=key), self.assertRaises(Blocked):
                    review(points)

    def test_order_and_compatibility(self):
        with self.assertRaises(Blocked):
            review(fixture()[::-1])
        with self.assertRaises(Blocked):
            review(fixture()[:2])
        with self.assertRaises(Blocked):
            review(fixture(), compatible=None)

    def test_boot_and_oneshot(self):
        for key, bad in (("boot", "1"), ("active", "active"), ("result", "failed")):
            points = fixture()
            points[2]["granted"][UNITS[1]][key] = bad
            with self.assertRaisesRegex(Blocked, "oneshot"):
                review(points)
        points = fixture()
        points[2]["boot"] = points[1]["boot"]
        with self.assertRaisesRegex(Blocked, "reboot"):
            review(points)

    def test_activation_and_service(self):
        for key, bad in (("gateway", "stale"), ("activation", False), ("granted", {})):
            points = fixture()
            points[2][key] = bad
            with self.assertRaises(Blocked):
                review(points)
        points = fixture()
        points[2]["granted"][UNITS[0]]["active"] = "inactive"
        with self.assertRaisesRegex(Blocked, "inactive grant"):
            review(points)

    def test_previous_build_and_both_packages(self):
        for index in (0, 2):
            for name in VERSIONS:
                points = fixture()
                points[index]["versions"][name] = "new"
                with self.assertRaisesRegex(Blocked, "build"):
                    review(points)
        points = fixture()
        points[2]["commit"] = "b" * 40
        with self.assertRaisesRegex(Blocked, "build"):
            review(points)
