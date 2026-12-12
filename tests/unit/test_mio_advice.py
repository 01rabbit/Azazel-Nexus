"""ADR-0030: the loop protocol and M.I.O. advice, advice only, no authority.

A fake model host stands in for the loopback port; nothing here opens a
socket. Tests that need the pinned Fabric or the pinned azazel-mio skip
without them, like the other Fabric boundary tests.
"""
from __future__ import annotations

import ast
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from azazel_nexus import fabric_boundary, loop_protocol, mio_advice
from azazel_nexus.audit import AuditLedger
from azazel_nexus.handoff import contains_network_address
from azazel_nexus.incident_explain import RECENT_SCHEMA, read_recent_incidents
from azazel_nexus.lite_import import KnowledgeRef
from azazel_nexus.loop_protocol import RECORD_CLASSES, admit
from azazel_nexus.mio_advice_ledger import all_segments, read_ledger
from azazel_nexus_runtime import mio_advised, mio_model_transport
from azazel_nexus_runtime.mio_model_transport import (
    ALLOWED_MODELS, HOST, PinsRefused, read_model_pins,
)

REPO = Path(__file__).resolve().parents[2]
RUNTIME = REPO / "runtime" / "src" / "azazel_nexus_runtime"
DIGEST = "a" * 64
OTHER = "b" * 64
INCIDENT = "inc-de30000000018080"


def _fabric_pinned() -> bool:
    try:
        import azazel_fabric
    except ImportError:
        return False
    return azazel_fabric.__version__ == fabric_boundary.FABRIC_PIN.lstrip("v")


needs_fabric = pytest.mark.skipif(not _fabric_pinned(), reason="pinned azazel-fabric not installed")


def _mio():
    return mio_advised.load_mio()


needs_mio = pytest.mark.skipif(_mio() is None, reason="pinned azazel-mio not installed")


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def row(ident=INCIDENT, techniques=("T1046",)) -> dict:
    recent = {"schema": RECENT_SCHEMA, "written_at": 1796860800.0, "incidents": [{
        "incident_id": ident, "state": "open", "first_seen": 1796860790.0,
        "last_seen": 1796860790.0, "count": 1, "most_severe": 3, "edge_would": "notify",
        "policy_reason": "severity_moderate_operator_notification",
        "technique_ids": list(techniques),
        "explanation": {"state": "pending", "route": "unavailable", "outcome": "unavailable",
                        "summary": "", "knowledge_refs": [], "failure_codes": []}}]}
    read = read_recent_incidents(json.dumps(recent).encode())
    assert read is not None
    return read["incidents"][0]


def knowledge_ref(technique="T1046") -> KnowledgeRef:
    return KnowledgeRef(technique_id=technique, name="Network Service Discovery",
                        summary="Adversaries may list services on remote hosts.",
                        claim_id=technique, bundle_digest="sha256:" + "c" * 64,
                        freshness="static", source_kind="knowledge_lite", generation=1,
                        trust_check="verified", as_of=now(), citation="")


# --- the registry ------------------------------------------------------------

def test_every_destination_is_the_advice_ledger_and_never_an_edge_path():
    assert loop_protocol.DESTINATIONS == {"mio_advice_ledger"}
    for spec in RECORD_CLASSES.values():
        assert spec.destination == "mio_advice_ledger"
        assert spec.authority in (None, "descriptive_only", "advisory_only")
        assert spec.fabric_model in fabric_boundary.LOOP_MODELS


def test_a_class_cannot_be_declared_with_authority_or_another_destination():
    with pytest.raises(ValueError):
        loop_protocol.RecordClass("x", "Claim", producer="p", destination="edge", authority=None)
    with pytest.raises(ValueError):
        loop_protocol.RecordClass("x", "Claim", producer="p", destination="mio_advice_ledger",
                                  authority="authoritative")


def test_an_unknown_record_class_is_refused():
    admission = admit("edge.enforce", {"schema_version": "mio-claim/v0.1"})
    assert (admission.admitted, admission.reason) == (False, "unknown_record_class")
    assert admission.audit_event()["record_class"] == "unknown"


@pytest.mark.parametrize("name", ["deception.contact", "edge.redirect_decision"])
def test_a_declared_class_that_is_not_routed_is_refused_before_validation(name):
    admission = admit(name, {"anything": True})
    assert (admission.admitted, admission.reason) == (False, "record_class_not_routed")


def test_without_the_pinned_fabric_nothing_is_admitted(monkeypatch):
    monkeypatch.setattr(fabric_boundary, "_import_fabric", lambda: (None, "absent"))
    admission = admit("edge.incident_claim", mio_advice.edge_claim(row()))
    assert (admission.admitted, admission.reason) == (False, "fabric_unavailable")
    assert admission.record is None


@needs_fabric
def test_the_wire_version_is_read_from_the_pinned_model_not_restated():
    from azazel_fabric.mio_contracts import AdvisoryResult, Claim, SituationFrame

    for name, model in (("Claim", Claim), ("SituationFrame", SituationFrame),
                        ("AdvisoryResult", AdvisoryResult)):
        assert fabric_boundary.loop_wire_version(name) == model.model_fields["schema_version"].default


@needs_fabric
@pytest.mark.parametrize("version", ["mio-claim/v0.2", "mio-claim/v1", "", None])
def test_an_unknown_schema_version_is_refused(version):
    payload = {**mio_advice.edge_claim(row()), "schema_version": version}
    admission = admit("edge.incident_claim", payload)
    assert (admission.admitted, admission.reason) == (False, "unknown_schema_version")


@needs_fabric
def test_a_claim_with_another_source_is_refused():
    payload = {**mio_advice.edge_claim(row()), "source": "knowledge_advisory"}
    assert admit("edge.incident_claim", payload).reason == "claim_source_refused"


@needs_fabric
@pytest.mark.parametrize("extra", [{"directive": "block"}, {"execute_now": True},
                                   {"authority": "authoritative"}])
def test_a_directive_or_authority_field_is_refused_by_fabric(extra):
    payload = {**mio_advice.edge_claim(row()), **extra}
    assert admit("edge.incident_claim", payload).reason == "record_invalid"


@needs_fabric
def test_an_admitted_record_carries_fabrics_canonical_digest():
    from azazel_fabric.mio_contracts import canonical_mio_json
    import hashlib

    admission = admit("edge.incident_claim", mio_advice.edge_claim(row()))
    assert admission.admitted and admission.destination == "mio_advice_ledger"
    assert admission.digest == hashlib.sha256(
        canonical_mio_json(admission.record).encode()).hexdigest()
    event = admission.audit_event()
    assert event["event_type"] == "loop.record" and "record" not in event


@needs_fabric
@pytest.mark.parametrize("field,value", [("executable", True), ("may_request_followup", True),
                                         ("contains_links", True), ("authority", "authoritative")])
def test_an_advisory_result_that_claims_to_act_is_refused(field, value):
    edge = admit("edge.incident_claim", mio_advice.edge_claim(row())).record
    payload = mio_advice.advisory_result(
        row(), frame_id="f", produced_at=now(), projected={"hypotheses": [], "evidence_gaps": [],
                                                           "recommendations": []},
        route_used="none", model=None, digest=None, claims=[edge], fallback_reason="no_model_pins")
    assert admit("mio.advisory_result", payload).admitted
    assert admit("mio.advisory_result", {**payload, field: value}).reason == "record_invalid"


# --- the authority boundary ------------------------------------------------------

#: What the advice unit and its transport may import from this product.
ALLOWED_PRODUCT_IMPORTS = {
    "azazel_nexus.audit", "azazel_nexus.incident_explain", "azazel_nexus.lite_import",
    "azazel_nexus.loop_protocol", "azazel_nexus.mio_advice", "azazel_nexus.mio_advice_ledger",
    ".mio_model_transport", ".runtime_paths", ".knowledge_client", ".mio_advice_store",
    ".status_snapshot", ".mio_model_settings",
}


def _imports(path: Path) -> set:
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom):
            found.add("." * node.level + (node.module or ""))
        elif isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
    return found


@pytest.mark.parametrize("name", ["mio_advised.py", "mio_model_transport.py",
                                  "mio_advice_store.py", "mio_model_settings.py"])
def test_the_advice_unit_reaches_no_edge_intake_ops_or_enforcement_module(name):
    imports = _imports(RUNTIME / name)
    product = {i for i in imports if i.startswith(("azazel_nexus", "."))}
    assert product <= ALLOWED_PRODUCT_IMPORTS, product - ALLOWED_PRODUCT_IMPORTS
    for forbidden in ("subprocess", "socket", "urllib", "dbus_next", "ctypes"):
        assert not any(i == forbidden or i.startswith(forbidden + ".") for i in imports)


def test_only_the_transport_speaks_http_and_only_to_the_loopback_literal():
    users = [p.name for p in RUNTIME.rglob("*.py") if "http.client" in _imports(p)]
    assert users == ["mio_model_transport.py"]
    source = (RUNTIME / "mio_model_transport.py").read_text(encoding="utf-8")
    assert HOST == "127.0.0.1"
    literals = {n.value for n in ast.walk(ast.parse(source))
                if isinstance(n, ast.Constant) and isinstance(n.value, str)
                and n.value.count(".") == 3 and n.value.replace(".", "").isdigit()}
    assert literals == {"127.0.0.1"}
    assert "localhost" not in source.replace("IPAddressAllow=localhost", "")


def test_the_library_records_carry_no_authority():
    assert (mio_advice.LABEL, mio_advice.AUTHORITY) == ("advice-only", "none")
    assert "Edge" in mio_advice.EDGE_NOTICE


# --- the pin file (deny by default) --------------------------------------------------

def _pins(tmp_path, value, mode=0o644):
    path = tmp_path / "model-pins.json"
    path.write_text(json.dumps(value) if not isinstance(value, str) else value)
    path.chmod(mode)
    return path


def _anyone(_info):
    return True


def test_no_pin_file_means_no_model(tmp_path):
    assert read_model_pins(tmp_path / "absent.json", owner_ok=_anyone) is None


def test_a_pin_file_not_owned_by_root_is_refused(tmp_path):
    path = _pins(tmp_path, {"schema": mio_model_transport.PINS_SCHEMA,
                            "models": [{"name": "qwen3.5:2b", "digest": DIGEST}]})
    with pytest.raises(PinsRefused):
        read_model_pins(path)  # the test account is not root
    assert read_model_pins(path, owner_ok=_anyone).models == (("qwen3.5:2b", DIGEST),)


def test_a_linked_pin_file_is_refused(tmp_path):
    target = _pins(tmp_path, {"schema": mio_model_transport.PINS_SCHEMA,
                              "models": [{"name": "qwen3.5:2b", "digest": DIGEST}]})
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(PinsRefused):
        read_model_pins(link, owner_ok=_anyone)


@pytest.mark.parametrize("models", [
    [{"name": "qwen3.5:0.8b", "digest": DIGEST}],
    [{"name": "llama3:8b", "digest": DIGEST}],
    [{"name": "qwen3.5:2b", "digest": "sha256:" + DIGEST}],
    [{"name": "qwen3.5:2b", "digest": DIGEST[:-1]}],
    [{"name": "qwen3.5:2b", "digest": DIGEST}, {"name": "qwen3.5:2b", "digest": OTHER}],
    [{"name": "qwen3.5:2b"}],
    [],
])
def test_a_model_outside_the_allowlist_or_without_an_exact_digest_is_refused(tmp_path, models):
    path = _pins(tmp_path, {"schema": mio_model_transport.PINS_SCHEMA, "models": models})
    with pytest.raises(PinsRefused):
        read_model_pins(path, owner_ok=_anyone)


def test_the_allowlist_is_adr_0022s():
    assert ALLOWED_MODELS == {"qwen3.5:2b", "qwen3:1.7b"}


# --- a fake model host ---------------------------------------------------------------

class FakeHost:
    """Stands in for `http.client.HTTPConnection`; records every request."""

    def __init__(self, installed=(("qwen3.5:2b", DIGEST),), down=False, answer=None,
                 swap_after_chat=False, remote=False):
        self.installed = list(installed)
        self.down, self.answer, self.swap, self.remote = down, answer, swap_after_chat, remote
        self.requests = []

    def __call__(self, host, port, timeout):
        assert (host, port) == ("127.0.0.1", 11434)
        return _Connection(self)


class _Response:
    def __init__(self, status, body):
        self.status, self._body = status, body

    def read(self, _limit):
        return self._body


class _Connection:
    def __init__(self, host):
        self.host = host

    def request(self, method, path, body=None, headers=None):
        if self.host.down:
            raise ConnectionRefusedError
        self.path, self.body = path, json.loads(body) if body else None
        self.host.requests.append((method, path, self.body))

    def getresponse(self):
        host = self.host
        if self.path == "/api/tags":
            models = [{"name": n, "size": 1, "digest": d,
                       **({"remote_host": "x"} if host.remote else {})} for n, d in host.installed]
            return _Response(200, json.dumps({"models": models}).encode())
        task_answer = host.answer(self.body) if host.answer else {}
        if host.swap:
            host.installed = [(n, OTHER) for n, _ in host.installed]
        return _Response(200, json.dumps({
            "model": self.body["model"], "done_reason": "stop",
            "message": {"content": json.dumps(task_answer)}}).encode())

    def close(self):
        pass


def model_answer(body):
    """A valid answer for M.I.O.'s task, shaped by M.I.O.'s own compiled schema."""
    schema = body["format"]
    props = schema.get("properties", {})
    if "hypotheses" in props:
        alts = props["hypotheses"]["items"]["properties"]["hypothesis_alternative_id"]["enum"]
        return {"hypotheses": [
            {"hypothesis_id": f"h{i + 1}", "hypothesis_alternative_id": alt, "status": "proposed",
             "statement": f"The probe may reflect {alt}.",
             "supporting_evidence_refs": ["ev:alert:1"] if i == 0 else [],
             "contradicting_evidence_refs": [], "assumptions": [],
             "falsification_conditions": ["Check for repeated probes."], "expected_observations": [],
             "missing_evidence": ["probe schedule"]} for i, alt in enumerate(alts[:2])]}
    if "evidence_gaps" in props:
        return {"evidence_gaps": []}
    return {"summary": "Keep observing.", "recommended_action": "OBSERVE",
            "rationale": "One event is recorded; more observation can separate the hypotheses.",
            "evidence_refs": ["ev:alert:1"], "limitations": []}


def _advisor(tmp_path, *, pins=None, host=None, mio="real", lookup=None):
    root = tmp_path / "root"
    (root / mio_advised.STATE_DIR.lstrip("/")).mkdir(parents=True)
    (root / mio_advised.STATUS_DIR.lstrip("/")).mkdir(parents=True)
    pin_path = root / mio_model_transport.PIN_FILE.lstrip("/")
    if pins is not None:
        pin_path.parent.mkdir(parents=True)
        pin_path.write_text(json.dumps({"schema": mio_model_transport.PINS_SCHEMA,
                                        "models": [{"name": n, "digest": d} for n, d in pins]}))
    return mio_advised.Advisor(
        root, mio=_mio() if mio == "real" else mio,
        knowledge_lookup=lookup or (lambda ids, deadline_s: (knowledge_ref(),)),
        pins_reader=lambda p: read_model_pins(p, owner_ok=_anyone),
        connection_factory=host or FakeHost(down=True),
        recent_path=tmp_path / "recent.json")


def _events(advisor):
    return [entry.event for entry in advisor.ledger]


def _advice(advisor):
    return [e for e in _events(advisor) if e["event_type"] == "mio.advice"]


@needs_fabric
@needs_mio
def test_without_a_pin_file_mio_answers_without_a_model_and_says_why(tmp_path):
    host = FakeHost()
    advisor = _advisor(tmp_path, host=host)
    advisor.open()
    assert advisor.advise(row()) == "mio.advice"
    (event,) = _advice(advisor)
    assert event["route"] == {"requested": "none", "used": "none", "model": None,
                              "model_digest": None, "fallback_reason": "no_model_pins"}
    assert event["display_label"] == mio_advice.DISPLAY_LABEL_NONE
    assert (event["label"], event["authority"]) == ("advice-only", "none")
    assert host.requests == []  # deny by default: the host is never asked
    record = event["fabric"]["advisory_result"]["record"]
    assert record["model_ref"] == mio_advice.MODEL_FREE_REF
    assert record["executable"] is False and record["authority"] == "advisory_only"
    read_ledger(advisor.ledger.state_dir, require_terminated=True)


@needs_fabric
@needs_mio
def test_a_pinned_model_answers_through_mio_and_is_named_with_its_digest(tmp_path):
    host = FakeHost(answer=model_answer)
    advisor = _advisor(tmp_path, pins=[("qwen3.5:2b", DIGEST)], host=host)
    advisor.open()
    advisor.advise(row())
    (event,) = _advice(advisor)
    assert event["route"] == {"requested": "local", "used": "local", "model": "qwen3.5:2b",
                              "model_digest": DIGEST, "fallback_reason": None}
    assert event["display_label"] == mio_advice.DISPLAY_LABEL_MODEL
    chats = [body for method, path, body in host.requests if path == "/api/chat"]
    assert chats and all(body["model"] == "qwen3.5:2b" for body in chats)
    # M.I.O. wrote every prompt; Nexus sent no address or raw event text.
    for body in chats:
        assert not contains_network_address(body["messages"][0]["content"])
    record = event["fabric"]["advisory_result"]["record"]
    assert record["model_ref"] == "qwen3.5:2b" and record["model_generation"] == DIGEST
    sources = {c["source"] for c in record["claim_set"]["claims"]}
    assert {"deterministic_core", "knowledge_advisory", "local_model"} <= sources


@needs_fabric
@needs_mio
@pytest.mark.parametrize("host,reason", [
    (FakeHost(down=True), "model_host_unavailable"),
    (FakeHost(installed=()), "model_not_installed"),
    (FakeHost(installed=(("qwen3.5:2b", OTHER),)), "model_digest_mismatch"),
    (FakeHost(remote=True), "model_not_installed"),
])
def test_a_model_that_cannot_be_used_falls_back_to_mio_without_one(tmp_path, host, reason):
    advisor = _advisor(tmp_path, pins=[("qwen3.5:2b", DIGEST)], host=host)
    advisor.open()
    advisor.advise(row())
    (event,) = _advice(advisor)
    assert event["route"]["used"] == "none" and event["route"]["fallback_reason"] == reason
    assert event["route"]["requested"] == "local"
    assert not [p for _, p, _ in host.requests if p == "/api/chat"]


@needs_fabric
@needs_mio
def test_a_model_replaced_during_a_call_is_refused_and_mio_falls_back(tmp_path):
    host = FakeHost(answer=model_answer, swap_after_chat=True)
    advisor = _advisor(tmp_path, pins=[("qwen3.5:2b", DIGEST)], host=host)
    advisor.open()
    advisor.advise(row())
    (event,) = _advice(advisor)
    assert event["route"]["used"] == "none"
    assert event["route"]["fallback_reason"] == "model_digest_mismatch"


@needs_fabric
@needs_mio
def test_each_incident_is_advised_once_and_every_admission_is_recorded(tmp_path):
    advisor = _advisor(tmp_path)
    recent = {"schema": RECENT_SCHEMA, "written_at": 1796860800.0,
              "incidents": [row("inc-" + "2" * 16), row("inc-" + "1" * 16)]}
    (tmp_path / "recent.json").write_text(json.dumps(recent))
    advisor.open()
    assert advisor.poll() == 2 and advisor.poll() == 0
    again = _advisor_reopen(advisor)
    assert again.pending() == []
    loop = [e for e in _events(advisor) if e["event_type"] == "loop.record"]
    assert {e["record_class"] for e in loop} == {
        "edge.incident_claim", "knowledge.lite_advisory", "mio.situation_frame",
        "mio.advisory_result"}
    assert all(e["admitted"] and e["destination"] == "mio_advice_ledger" for e in loop)
    status = mio_advice.read_status_snapshot(advisor.status_path.read_bytes())
    assert status["schema"] == mio_advice.STATUS_SCHEMA and len(status["advice"]) == 2
    assert status["authority"] == "none" and status["model_pins"] == "absent"
    assert [a["incident_id"] for a in status["advice"]] == ["inc-" + "2" * 16, "inc-" + "1" * 16]


def _advisor_reopen(advisor):
    again = mio_advised.Advisor(advisor.root, mio=advisor.mio, recent_path=advisor.recent_path)
    again.open()
    return again


@needs_fabric
def test_without_mio_the_incident_is_recorded_as_not_advised(tmp_path):
    advisor = _advisor(tmp_path, mio=None)
    advisor.open()
    assert advisor.advise(row()) == "mio.advice.refused"
    refused = [e for e in _events(advisor) if e["event_type"] == "mio.advice.refused"]
    assert [e["reason"] for e in refused] == ["mio_unavailable"]


def test_without_fabric_nothing_is_advised_and_the_refusal_is_recorded(tmp_path, monkeypatch):
    monkeypatch.setattr(fabric_boundary, "_import_fabric", lambda: (None, "absent"))
    advisor = _advisor(tmp_path, mio=None)
    advisor.open()
    assert advisor.advise(row()) == "mio.advice.refused"
    events = _events(advisor)
    assert events[0]["reason"] == "fabric_unavailable" and events[0]["admitted"] is False
    assert events[-1] == {**events[-1], "event_type": "mio.advice.refused",
                          "reason": "fabric_unavailable", "authority": "none"}


@needs_fabric
@needs_mio
def test_the_advice_unit_writes_only_its_ledger_and_its_status(tmp_path):
    advisor = _advisor(tmp_path, pins=[("qwen3.5:2b", DIGEST)], host=FakeHost(answer=model_answer))
    (tmp_path / "recent.json").write_text(json.dumps(
        {"schema": RECENT_SCHEMA, "written_at": 1796860800.0, "incidents": [row()]}))
    before = {p for p in tmp_path.rglob("*")}
    advisor.open()
    advisor.poll()
    written = {p.relative_to(advisor.root).as_posix() for p in set(tmp_path.rglob("*")) - before
               if p.is_file()}
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    assert written == {f"var/lib/azazel/state/mio-advice/segments/{day}.jsonl",
                       "var/lib/azazel/run/mio-advice-status/status.json"}


@needs_fabric
@needs_mio
def test_a_broken_ledger_is_refused_at_start(tmp_path):
    advisor = _advisor(tmp_path)
    advisor.open()
    advisor.advise(row())
    (path,) = all_segments(advisor.ledger.state_dir)
    lines = path.read_text().splitlines()
    tampered = json.loads(lines[-1])
    tampered["event"]["authority"] = "edge"
    path.write_text("\n".join(lines[:-1] + [json.dumps(tampered)]) + "\n")
    with pytest.raises(Exception):
        _advisor_reopen(advisor)


# --- the strict reader -----------------------------------------------------------------

@needs_fabric
@needs_mio
@pytest.mark.parametrize("change", [
    lambda e: e.update(authority="edge"),
    lambda e: e.update(label="decision"),
    lambda e: e["route"].update(fallback_reason="because"),
    lambda e: e["route"].update(used="local"),
    lambda e: e["route"].update(model="qwen3.5:2b"),
    lambda e: e["fabric"]["advisory_result"]["record"].update(executable=True),
    lambda e: e.update(extra=1),
])
def test_the_reader_refuses_an_advice_event_that_claims_more(tmp_path, change):
    advisor = _advisor(tmp_path)
    advisor.open()
    advisor.advise(row())
    (event,) = _advice(advisor)
    event = json.loads(json.dumps(event))
    mio_advice.read_advice_event(json.loads(json.dumps(event)))
    change(event)
    with pytest.raises(mio_advice.AdviceRefused):
        mio_advice.read_advice_event(event)


# -- ADR-0030 Q3: the advice unit's own copy of the recent snapshot ----------


def test_the_explainer_copies_recent_for_advice_byte_for_byte(tmp_path):
    """The advice unit reads a copy in a leaf of its own read-only group,
    never the operator snapshot through `azazel-operator` (owner, Q3)."""

    import stat

    from test_incident_explaind import make

    advice = tmp_path / "advice-copy"
    advice.mkdir()
    e = make(tmp_path, advice_recent_path=advice / "recent.json")
    e.poll()
    assert (advice / "recent.json").read_bytes() == (tmp_path / "recent.json").read_bytes()
    assert stat.S_IMODE((advice / "recent.json").stat().st_mode) == 0o640


def test_the_advice_unit_reads_the_copy_not_the_operator_snapshot():
    from azazel_nexus_runtime import runtime_paths

    from azazel_nexus.layout import LAYOUT

    path = runtime_paths.incident_recent_advice_path()
    assert path.parent == runtime_paths._under("/var/lib/azazel/run/incident-recent-advice")
    assert path != runtime_paths.incident_recent_path()
    spec = next(s for s in LAYOUT if s.path == "/var/lib/azazel/run/incident-recent-advice")
    assert (spec.mode, spec.owner, spec.group) == (0o2750, "azexplain", "azincident-recent")
    source = (Path(__file__).resolve().parents[2] / "runtime/src/azazel_nexus_runtime"
              / "mio_advised.py").read_text(encoding="utf-8")
    assert "incident_recent_advice_path()" in source
    assert "incident_recent_path()" not in source
