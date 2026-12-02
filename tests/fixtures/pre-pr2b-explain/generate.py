"""Write the pre-PR2b explainer fixture with the build *before* PR2b.

Not run by the test suite. It needs a checkout of the commit that PR2b
replaced (`f406276`) and the pinned M.I.O. wheel, because the point is to use
that build's own writers: its fast-assistance adapter, its `read_mio_reply`,
its `Explainer` (checkpoint, recent rows, explanation ledger, status and UI
copies) and its `AuditLedger` for the incident chain. Run from the root of
that checkout:

    PYTHONPATH=src:runtime/src:tests/unit:. python3 \
        <this repository>/tests/fixtures/pre-pr2b-explain/generate.py <out-dir>

and copy `<out-dir>/root` over `tests/fixtures/pre-pr2b-explain/root`.

What the old build writes, and the new build must accept and not show:

- transition 1 (opened): a `not_queried` fast assistance, and the
  `not_queried` projection the old build added to every row;
- transition 2 (updated, escalated): M.I.O.'s fast assistance carries a Full
  Node Context response the old adapter received (`full_node_context_status:
  received`, `fabric_knowledge_context_advisory` with a source-reported fact);
  the recent row's explanation carries the old `full_node_context`
  projection of it;
- five other incidents open in the same minute (`not_queried`);
- transition 3 (updated, escalated again): appended when the minute's six
  explanations are used, so it is left pending in the checkpoint and the new
  build replays it after a restart.

Addresses are documentation ranges (RFC 5737) and names are under example.com
(RFC 2606); identifiers are synthetic. M.I.O. drops a source-reported fact
about a documentation address, so the fact names a host instead.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sys
import time
from pathlib import Path

OUT = Path(sys.argv[1]).resolve()
BASE = Path.cwd()

_spec = importlib.util.spec_from_file_location("example", BASE / "tools" / "build_handoff_example.py")
example = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(example)

#: The source-reported fact text; the new build must never show it.
FACT = "A synthetic source reports this pre-PR2b fact."


def fabric_response(now: float) -> dict:
    from datetime import UTC, datetime

    def iso(t):
        return datetime.fromtimestamp(t, UTC).isoformat().replace("+00:00", "Z")
    return {
        "schema_version": "knowledge-context-response/v1",
        "request_id": "req-synthetic-1", "correlation_id": "corr-synthetic-1",
        "source_product": "azazel_nexus", "source_ref": "nexus:synthetic-query",
        "provider_id": "knowledge-node-1",
        "snapshot": {"ref": "knowledge:snapshot-1", "state": "partial", "as_of": iso(now - 10)},
        "facts": [{"claim_class": "source_reported_fact", "fact_id": "fact-1",
                   "subject": {"entity_type": "host", "value": "host-1.example.com"},
                   "predicate": "listed_by", "value": FACT,
                   "provenance": ["knowledge:intel-index"]}],
        "inferences": [], "unknowns": ["synthetic source freshness not provided"],
        "limitations": ["synthetic test data"],
        "generated_at": iso(now - 5), "expires_at": iso(now + 3600),
        "authority": "advisory_only",
    }


def main() -> int:
    from azazel_nexus import runtime_paths
    from azazel_nexus.audit import AuditLedger
    from azazel_nexus.local_advisory import build_options, delivered_document, read_frame
    from azazel_nexus_runtime import mio_fast_assistance as adapter
    from azazel_nexus_runtime.incident_explaind import Explainer

    if OUT.exists():
        shutil.rmtree(OUT)
    root = OUT / "root"
    root.mkdir(parents=True)

    def directory(path, mode=0o755):
        path = root / path
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, mode)
        return path
    incidents = directory("var/lib/azazel/edge-incidents", 0o750)
    state = directory("var/lib/azazel/incident-explain", 0o700)
    status_dir = directory("var/lib/azazel/run/incident-explain-status")
    for name in ("incident_explain_status", "incident_recent"):
        runtime_paths.snapshot_path(name, root, reader="ui").parent.mkdir(parents=True, exist_ok=True)
    calls = []

    def mio(frame):
        options = build_options(frame)
        body = delivered_document(frame, (), options,
                                  {"option_id": "other_suspicious", "kind": "other_suspicious"},
                                  list(options), None, "deterministic")
        checked = read_frame(frame)
        if len(calls) == 1:        # the escalation: the row's latest explanation
            fast = adapter.fast_assistance(
                checked, deadline_s=2.0,
                # The old adapter judged the response against the wall clock.
                fabric_knowledge_context_response=fabric_response(int(time.time())))
        else:
            fast = adapter.fast_assistance(checked, deadline_s=2.0)
        calls.append(fast["full_node_context_status"])
        return {"route": "local", "outcome": "answered", "reason": "local",
                "ledger_seq": len(calls), **body, "fast_assistance": fast}

    clock = [example.OPENED + 30]
    explainer = Explainer(
        incidents=incidents, state=state, status_path=status_dir / "status.json",
        clock=lambda: clock[0], monotonic=lambda: clock[0], mio=mio,
        knowledge=lambda ids: (), audit=lambda event: None, guidance=lambda frame: None,
        ui_status_path=runtime_paths.snapshot_path("incident_explain_status", root, reader="ui"),
        ui_recent_path=runtime_paths.snapshot_path("incident_recent", root, reader="ui"))
    explainer.prepare()
    ledger = AuditLedger(incidents / "2026-10-29.jsonl")
    t = example.transition
    D = example.DIGESTS
    ledger.append(t("opened", example.OPENED, 1, 3, "throttle",
                    "severity_elevated_throttle_reversible", D[0], D[0]))
    explainer.poll()
    ledger.append(t("updated", example.OPENED + 60, 14, 2, "throttle",
                    "severity_elevated_throttle_reversible", D[0], D[1]))
    clock[0] = example.OPENED + 120
    explainer.poll()
    # Five other incidents open in the same minute: with the escalation above
    # they use the six explanations a minute allows (MAX_PER_MINUTE).
    for n in range(2, 7):
        ledger.append(t("opened", example.OPENED + 100 + n, 1, 3, "throttle",
                        "severity_elevated_throttle_reversible", D[0], D[0],
                        incident_id=f"inc-5eed0000c0ffee{n:02x}"))
    explainer.poll()
    ledger.append(t("updated", example.OPENED + 130, 20, 1, "throttle",
                    "severity_elevated_throttle_reversible", D[0], D[2]))
    explainer.poll()            # rate limit: left pending in the checkpoint
    assert calls == ["not_queried", "received"] + ["not_queried"] * 5, calls
    second = json.loads((state / "explanations" / "2026-10-29.jsonl").read_text().splitlines()[1])
    assert second["mio"]["fast_assistance"]["fabric_knowledge_context_advisory"] is not None
    recent = json.loads(runtime_paths.snapshot_path("incident_recent", root, reader="ui").read_text())
    shown = recent["incidents"][0]["explanation"]["fast_assistance"]["full_node_context"]
    assert shown["full_node_context_status"] == "received", shown
    cursor = json.loads((state / "cursor.json").read_text())
    assert cursor["pending"], "the third transition must stay pending"
    (OUT / "generated.json").write_text(json.dumps({
        "fast_assistance_statuses": calls, "pending": len(cursor["pending"])}, indent=1) + "\n")
    print("written", root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
