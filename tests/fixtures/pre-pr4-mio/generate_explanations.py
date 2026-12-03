"""Write the pre-PR4 explanation fixture with the build *before* PR4.

Not run by the test suite. Like `generate.py` next to it, it needs a checkout
of the commit PR4 replaced (`6d0acdf`), so that the records are that build's:
its record reader (`read_record`) and its recent-incident writer
(`build_recent_incident`, `build_recent_incidents`). Run from the root of that
checkout:

    PYTHONPATH=src:runtime/src:tests/unit:. python3 \
        <this repository>/tests/fixtures/pre-pr4-mio/generate_explanations.py \
        <this repository>/tests/fixtures/pre-pr4-mio

It writes, for the handoff example's incident (`tools/build_handoff_example.py`):

- `explanations.jsonl`: three explanation records whose `mio` is a local-route
  answer, one for each delivery the older build had (model, embedding and
  keyword matching), each with the generation method and model identity that
  build recorded (`local-replies.json`);
- `recent.json`: the recent snapshot that build wrote for the incident after
  the last of them, whose row is `explained` on the local route with the
  answer's summary (the model delivery, whose English banner the
  summary keeps).

ADR-0016 removed the local route. This build must read both, keep them as
written and show none of them (tests/unit/test_pre_pr4_explanations.py).
Identifiers are synthetic.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

OUT = Path(sys.argv[1]).resolve()
HERE = Path(__file__).resolve().parent


def main() -> int:
    from azazel_nexus.incident_explain import (
        build_recent_incident, build_recent_incidents, read_record, read_transition)

    spec = importlib.util.spec_from_file_location(
        "build_handoff_example", Path("tools/build_handoff_example.py").resolve())
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    replies = json.loads((HERE / "local-replies.json").read_text(encoding="utf-8"))

    t = read_transition(example.transition(
        "opened", example.OPENED, 1, 3, "throttle", "severity_elevated_throttle_reversible",
        example.DIGESTS[0], example.DIGESTS[0]))
    records = []
    for n, source in enumerate(("keyword", "embedding", "model")):
        records.append(read_record({
            "incident_id": example.INCIDENT, "explained_at": example.OPENED + 30 + 30 * n,
            "transition": "opened" if n == 0 else "updated", "edge_would": "throttle",
            "policy_reason": "severity_elevated_throttle_reversible", "attack_type": "absent",
            "technique_ids": ["T1046"], "mio": replies[source]["mio"],
            "knowledge_refs": [], "knowledge_state": "no_context", "failure_codes": []}))
    row = build_recent_incident(t, record=records[-1])
    recent = build_recent_incidents([row], example.OPENED + 120)

    (OUT / "explanations.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in records),
        encoding="utf-8")
    (OUT / "recent.json").write_text(
        json.dumps(recent, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
