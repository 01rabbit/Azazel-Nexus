import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "edge_incidents", Path(__file__).resolve().parents[2] / "tools/edge_decoy/edge_incidents.py")
ei = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ei)


def _edge(at, sid, src="198.51.100.7", result="applied", reason="severity_high_redirect_to_decoy"):
    return {"normalized": {"sid": sid, "ingest_epoch": at, "src_ip": src, "severity": 2},
            "enforcement": {"selected_action": "redirect", "result": result, "policy_reason": reason,
                            "metadata": {"original_dst_port": 22, "selected_decoy_port": 12222,
                                         "release_due_epoch": at + 120}}}


def test_groups_by_source_and_kind_and_keeps_no_address():
    now = 1_800_000_000.0
    rows = [_edge(now - 100, 9100002), _edge(now - 90, 9100002), _edge(now - 80, 9100001),
            _edge(now - 70, 9100002, src="203.0.113.9", result="no_disruptive_action",
                  reason="severity_high_redirect_to_decoy:safety_refused:protected_flow:management:x")]
    decoy = [{"src": "198.51.100.7", "via": "edge_redirect", "service": "ssh", "at": "2027-01-15T08:00:00Z",
              "ssh": {"attempts": 3}}]
    snap = ei.build(rows, decoy, now)
    assert snap["schema"] == ei.SCHEMA and len(snap["incidents"]) == 3
    text = json.dumps(snap)
    assert "198.51.100.7" not in text and "203.0.113.9" not in text
    scan = [i for i in snap["incidents"] if i["edge"]["kind"] == "scan_then_ssh" and i["edge"]["result"] == "applied"][0]
    assert scan["row"]["count"] == 2 and scan["row"]["technique_ids"] == ["T1046"]
    assert scan["edge"]["decoy_port"] == 12222 and scan["edge"]["lease_s"] == 120
    refused = [i for i in snap["incidents"] if i["edge"]["result"] == "refused_protected"][0]
    assert refused["row"]["policy_reason"] == "severity_high_redirect_to_decoy"


def test_rows_pass_the_strict_recent_reader():
    import pytest
    try:
        from azazel_nexus.incident_explain import read_recent_incidents
    except ModuleNotFoundError:  # tomllib: Python 3.11+
        pytest.skip("needs Python 3.11+")
    now = 1_800_000_000.0
    snap = ei.build([_edge(now - 10, 9100001)], [], now)
    raw = json.dumps({"schema": "azazel-nexus/recent-incidents/v1", "written_at": now,
                      "incidents": [i["row"] for i in snap["incidents"]]}).encode()
    assert read_recent_incidents(raw) is not None
