"""Contract consistency and synthetic drift cases. No host or service discovery."""
import json
import subprocess
import sys
import unittest
from unittest.mock import Mock
from pathlib import Path, PurePosixPath

import layout_preflight as p


def reference():
    return json.loads(Path(__file__).with_name('synthetic_layout.json').read_text(encoding="utf-8"))


def snapshot():
    ref = p.contract(reference())
    rows = [dict(path=k, type="file", nlink=1) for k in ref["files"]]
    rows += [dict(path=k, type="link", target=v["target"]) for k, v in ref["links"].items()]
    rows += [dict(path=k, type="socket") for k in ref["sockets"]]
    rows.append(dict(path=ref["lure_directory"], type="directory"))
    listeners = [dict(path=k, kind="unix-stream", holders=v["holders"], listening=True,
                      namespace=v["namespace"]) for k, v in ref["sockets"].items()]
    units = []
    for name, unit in ref["units"].items():
        masked = unit["enablement"].startswith("masked")
        units.append(dict(name=name, loaded="masked" if masked else "loaded",
                          active="inactive" if masked else "active", **unit))
    return dict(schema=ref["schema"], complete=True, nodes=rows, units=units, listeners=listeners)


class Contract(unittest.TestCase):
    def setUp(self):
        self.s = snapshot()
        self.nodes = {x["path"]: x for x in self.s["nodes"]}
        self.units = {x["name"]: x for x in self.s["units"]}

    def blocked(self, key, section="layout_findings"):
        result = p.review(self.s, reference=reference())
        self.assertEqual(result["decision"], "BLOCK")
        self.assertIn(key, result[section])

    def test_contract_shape(self):
        c = p.contract(reference())
        self.assertEqual((len(c["files"]), len(c["links"]), len(c["sockets"]),
                          len(c["units"])), (13, 13, 2, 10))
        self.assertEqual(len(self.nodes), 29)
        self.assertEqual(sum(v["kind"] == "enable" for v in c["links"].values()), 8)
        for name, unit in self.units.items():
            self.assertIn(unit["fragment"], self.nodes)
            self.assertEqual(PurePosixPath(unit["fragment"]).name, name)
            for target in unit["triggers"]:
                self.assertIn(target, self.units)
        for key, row in c["links"].items():
            if row["kind"] == "enable":
                self.assertIn(row["target"], c["files"])
                self.assertEqual(PurePosixPath(key).name, PurePosixPath(row["target"]).name)
        for spec in c["sockets"].values():
            self.assertTrue(set(spec["holders"]) <= (set(self.units) | {"systemd"}))

    def test_match_is_not_deployment_authority(self):
        self.assertEqual(p.review(self.s, reference=reference())["decision"], "LAYOUT_CHECKS_ONLY")

    def test_link_target_per_kind(self):
        for key, link in p.contract(reference())["links"].items():
            with self.subTest(path=key):
                self.nodes[key]["target"] += "/other"
                self.blocked(link["kind"] + "_target")
                self.nodes[key]["target"] = link["target"]

    def test_missing_and_unknown_do_not_cancel(self):
        self.s["nodes"][0]["path"] = "/synthetic/secret-not-for-logs"
        self.blocked("missing_node")
        self.blocked("unexpected_node")
        self.assertNotIn("secret-not-for-logs", json.dumps(p.review(self.s, reference=reference())))

    def test_duplicate_or_incomplete(self):
        for kind in ("units", "nodes", "listeners"):
            self.s = snapshot()
            self.s[kind].append(self.s[kind][0])
            self.blocked("invalid_snapshot")
        self.s = snapshot()
        self.s["complete"] = 1
        self.blocked("invalid_snapshot")

    def test_hardlinked_file(self):
        self.s["nodes"][0]["nlink"] = 2
        self.blocked("file_links")

    def test_lure_directory_type(self):
        self.nodes[p.contract(reference())["lure_directory"]]["type"] = "link"
        self.blocked("node_type")

    def test_socket_replaced(self):
        self.nodes[self.s["listeners"][0]["path"]]["type"] = "file"
        self.blocked("node_type")

    def test_missing_listener(self):
        self.s["listeners"].pop()
        self.blocked("missing_listener", "health_findings")

    def test_service_name_is_not_socket_name(self):
        row = next(x for x in self.s["listeners"] if x["path"].endswith("/east.sock"))
        row["holders"] = ["demo-worker.service"]
        self.blocked("holder", "health_findings")

    def test_namespace_mismatch(self):
        row = next(x for x in self.s["listeners"] if x["path"].endswith("/east.sock"))
        row["namespace"] = "host"
        self.blocked("namespace", "health_findings")

    def test_not_listening(self):
        self.s["listeners"][0]["listening"] = False
        self.blocked("not_listening", "health_findings")

    def test_socket_activation(self):
        self.units["demo-worker.socket"]["active"] = "inactive"
        self.blocked("socket_unit_not_active", "health_findings")

    def test_runtime_mask_preserves_enable_link(self):
        u = self.units["demo-temporary.service"]
        self.assertIn("/etc/systemd/system/demo.target.wants/" + u["name"], self.nodes)
        u["enablement"] = "enabled"
        self.blocked("unit_enablement")

    def test_dropin_loss(self):
        self.s["nodes"].remove(next(x for x in self.s["nodes"] if x["path"].endswith(".conf")))
        self.blocked("missing_node")

    def test_trigger_drift(self):
        self.units["demo-local.socket"]["triggers"] = []
        self.blocked("unit_triggers")

    def test_gateway_failure_with_matching_layout(self):
        for name in p.contract(reference())["required_active"]:
            self.units[name]["active"] = "failed"
        report = p.review(self.s, reference=reference())
        self.assertEqual(report["layout"], "MATCH")
        # One required worker also owns a socket in the reference layout.
        self.assertEqual(report["health_findings"], {
            "failed_unit": 2, "gateway_not_active": 2, "socket_unit_not_active": 1,
        })
        self.assertEqual(report["decision"], "BLOCK")

    def test_unknown_template_not_required_running(self):
        self.assertIn("/usr/lib/systemd/system/demo-job@.service", self.nodes)
        self.assertNotIn("demo-job@.service", self.units)
        self.units["demo-watcher.service"]["active"] = "inactive"
        self.assertEqual(p.review(self.s, reference=reference())["layout"], "MATCH")

    def test_stdin_contract(self):
        for raw, code in [(json.dumps(dict(reference=reference(), snapshot=self.s)).encode(), 0), (b'{"a":0,"a":1}', 2),
                          (b"private-invalid-input", 2), (b"x" * (p.LIMIT + 1), 2)]:
            result = subprocess.run([sys.executable, "-I", "-B", p.__file__], input=raw,
                                    capture_output=True, timeout=10)
            self.assertEqual(result.returncode, code)
            self.assertFalse(result.stderr)
            self.assertNotIn(b"private-invalid-input", result.stdout)

    def test_stop_before_capacity_work(self):
        pair = Mock()
        self.units["demo-engine.service"]["active"] = "inactive"
        self.assertEqual(p.checked_plan(pair, self.s, reference=reference(), budget=100)["decision"], "BLOCK")
        pair.preflight.assert_not_called()
        pair.capture.assert_not_called()

    def test_capacity_stop_propagates(self):
        pair = Mock()
        pair.preflight.return_value = dict(minimum=10240, manifest_minimum=256,
                                           problems=["archive budget"])
        self.assertEqual(p.checked_plan(pair, self.s, reference=reference(), budget=100)["decision"], "BLOCK")
        pair.preflight.assert_called_once_with(budget=100)
        pair.capture.assert_not_called()

    def test_invalid_reference_does_not_authorize(self):
        for ref in (None, {}, dict(reference(), required="missing")):
            self.assertEqual(p.review(self.s, reference=ref)["decision"], "BLOCK")
