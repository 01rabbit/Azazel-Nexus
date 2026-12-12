"""az-mio-advised: M.I.O. advice for the operator on each Edge incident (ADR-0030 D3).

Reads the explainer's recent-incidents snapshot (Edge incidents that intake
and the explainer have already validated; read through the strict reader)
from the explainer's copy in `/var/lib/azazel/run/incident-recent-advice`,
whose read-only group `azincident-recent` only this unit carries (ADR-0030
Q3; never `azazel-operator`),
asks Knowledge Lite through its read socket for the techniques the incident
names, and asks M.I.O.'s `AssistantCore` for advice. M.I.O. compiles every
prompt, validates every model answer and falls back to its model-free path
(ADR-0022 Decision 0). A model is used only through the pinned loopback
transport (`mio_model_transport`) and only when the root-owned pin file names
it with its digest and the operator's settings, written by the operations
service, leave it in (`mio_model_settings.narrow`: settings only narrow, and
refused settings mean no model); otherwise M.I.O. answers without one, and
the record says why.

Every record that crosses between the loop's parts is offered to the loop
protocol (`azazel_nexus.loop_protocol.admit`), which validates it with the
pinned Fabric model; every admission and refusal is appended to this unit's
hash-chained ledger, and so is the advice. Each incident is advised once.
The ledger is daily segments with one chain, kept 30 days or 64 MiB
(`mio_advice_store`); its strict reader is `azazel_nexus.mio_advice_ledger`.

After every poll the unit writes its status snapshot
(`azazel-nexus/mio-advice-status/v2`) to the operator leaf and a
byte-identical copy to the read-only UI's leaf (ADR-0007), which
`azazel-nexus status` and the console show (ADR-0030 D9). Both are read
again through `mio_advice.read_status_snapshot`; nothing else reads them.

What this unit cannot do: reach Edge, its configuration or its sockets;
write to intake, the explainer, the operations service or any enforcement
path; open any address but the model host's on `127.0.0.1`. It holds no
capability and runs as `azmioadvice`. Its advice is labelled `advice-only`
with `authority: none`; when Edge is degraded or absent it still decides
nothing.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from azazel_nexus.incident_explain import RECENT_BYTES, read_recent_incidents
from azazel_nexus.lite_import import TECHNIQUE_ID
from azazel_nexus.loop_protocol import admit
from azazel_nexus.mio_advice import (
    ADVICE_EVENT, ADVICE_REFUSALS, ADVICE_REFUSED_EVENT, STATUS_BYTES, STATUS_LATEST,
    advice_event, advisory_result, edge_claim, knowledge_claim, project_assistance,
    read_advice_event, situation_frame, status_snapshot,
)
from azazel_nexus.mio_advice_ledger import RETENTION_BYTES, RETENTION_DAYS

from .mio_advice_store import AdviceLedgerFull, AdviceStore

from .mio_model_settings import SETTINGS_FILE, SettingsRefused, narrow, read_settings
from .mio_model_transport import PIN_FILE, PinsRefused, TIMEOUT_S, open_transport, read_model_pins
from .runtime_paths import ROOT, incident_recent_advice_path, ui_copy_path
from .status_snapshot import UiCopy

__all__ = ["Advisor", "STATE_DIR", "STATUS_DIR", "load_mio", "main"]

STATE_DIR = "/var/lib/azazel/state/mio-advice"
STATUS_DIR = "/var/lib/azazel/run/mio-advice-status"
STATUS_NAME = "status.json"
POLL_S = 15.0
#: Advise at most this many new incidents per poll; the rest wait.
PER_POLL = 2
MAX_TECHNIQUES = 8
KNOWLEDGE_DEADLINE_S = 0.5

#: Why an incident got no advice at all. Closed (`mio_advice.ADVICE_REFUSALS`).
REFUSALS = ADVICE_REFUSALS


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_mio():
    """The pinned azazel-mio's names this unit uses, or None without it."""
    try:
        from azazel_mio import (  # noqa: PLC0415
            AssistantCore, KnowledgeLiteAdvisory, MioModelUnavailable, MioSituationFrame,
        )
        from azazel_mio.playbook import compiled_model_response_schema  # noqa: PLC0415
    except ImportError:
        return None
    return SimpleNamespace(AssistantCore=AssistantCore, KnowledgeLiteAdvisory=KnowledgeLiteAdvisory,
                           MioModelUnavailable=MioModelUnavailable,
                           MioSituationFrame=MioSituationFrame,
                           schema_for=compiled_model_response_schema)


def technique_ids_of(row: dict) -> tuple:
    """The incident's techniques and the explanation's cited ones, once each."""
    ids = list(row["technique_ids"])
    ids += [r.get("technique_id") for r in row.get("explanation", {}).get("knowledge_refs", [])
            if isinstance(r, dict)]
    out = []
    for item in ids:
        if isinstance(item, str) and TECHNIQUE_ID.fullmatch(item) and item not in out:
            out.append(item)
    return tuple(out[:MAX_TECHNIQUES])


def _mio_frame(mio, row: dict, *, now: str):
    """M.I.O.'s own situation frame (v2), from closed fields only."""
    ident = row["incident_id"]
    trace_id = f"mio-{ident[4:]}-1"
    techniques = ",".join(row["technique_ids"]) or "none"
    facts = (
        f"Edge would {row['edge_would']} (Edge's own decision; Nexus does not know whether it was carried out)",
        f"Edge policy_reason: {row['policy_reason']}",
        f"incident state: {row['state']}; event count: {row['count']}; most severe: {row['most_severe']}",
        f"techniques named by the incident: {techniques}",
    )
    return mio.MioSituationFrame.build(
        frame_id=f"{trace_id}:frame", trace_id=trace_id, created_at=now,
        mission="Advise the operator on one Azazel-Edge incident; advice only, no operational authority",
        current_defensive_state="OBSERVE", threat_level="UNKNOWN",
        known_facts=facts,
        unknowns=("Whether Edge carried out its decision",
                  "Source and destination addresses are not available to this advice"),
        evidence_refs=("ev:alert:1",),
        provenance={"known_facts": ("evidence_plane",), "evidence_refs": ("evidence_plane",),
                    "unknowns": ("frame_builder",)},
        soc_summary=(f"Edge incident {ident}: Edge would {row['edge_would']}; "
                     f"policy_reason={row['policy_reason']}; techniques={techniques}"))


class Advisor:
    """One advice ledger and the incidents it has already advised."""

    def __init__(self, root: Path = ROOT, *, mio=None, knowledge_lookup=None,
                 pins_reader=read_model_pins, settings_reader=read_settings,
                 connection_factory=None,
                 now=_now, recent_path: Path | None = None, clock=time.time,
                 monotonic=time.monotonic, ui_path: Path | None = None):
        self.root = Path(root)
        self.ledger = AdviceStore(self.root / STATE_DIR.lstrip("/"), clock=clock,
                                  monotonic=monotonic)
        self.status_path = self.root / STATUS_DIR.lstrip("/") / STATUS_NAME
        self.ui = UiCopy(ui_path, name="az-mio-advised")
        self.clock = clock
        self.recent_path = recent_path or incident_recent_advice_path()
        self.mio = mio
        self.knowledge_lookup = knowledge_lookup
        self.pins_reader = pins_reader
        self.settings_reader = settings_reader
        self.connection_factory = connection_factory
        self.now = now
        self.seen: set[str] = set()
        self.advice: list[dict] = []
        self.pins_state = "absent"
        self.fabric_state = "not_checked"
        #: True when today's ledger segment is full: advice waits for the next day.
        self.full = False

    # -- the ledger --------------------------------------------------------

    def open(self) -> None:
        """Verify the ledger strictly and remember what it already advised.

        Refuses (`AdviceLedgerRefused`) a broken chain, an oversized segment
        or an event outside this build's shapes; the unit does not start.
        """
        reading = self.ledger.open()
        self.seen |= reading.seen
        self.advice = reading.advice[-STATUS_LATEST:]

    def _append(self, event: dict) -> None:
        self.ledger.append(event)

    def _refuse(self, row: dict, reason: str) -> None:
        self._append({"event_type": ADVICE_REFUSED_EVENT, "incident_id": row["incident_id"],
                      "reason": reason, "authority": "none", "generated_at": self.now()})

    def _offer(self, record_class: str, payload: dict):
        admission = admit(record_class, payload)
        event = admission.audit_event()
        event["incident_ref"] = payload.get("trace_id") or payload.get("claim_id")
        self._append(event)
        return admission

    # -- one incident --------------------------------------------------------

    def _knowledge(self, ids: tuple):
        if not ids or self.knowledge_lookup is None:
            return (), "no_context"
        try:
            return tuple(self.knowledge_lookup(ids, deadline_s=KNOWLEDGE_DEADLINE_S)), "available"
        except Exception:  # noqa: BLE001 -- a fixed word, never the client's text
            return (), "knowledge_unavailable"

    def _route(self):
        """(requested route, transport or None, fallback reason or None)."""
        try:
            pins = self.pins_reader(self.root / PIN_FILE.lstrip("/"))
        except PinsRefused:
            self.pins_state = "refused"
            return "none", None, "model_pins_refused"
        if pins is None:
            self.pins_state = "absent"
            return "none", None, "no_model_pins"
        self.pins_state = "loaded"
        # The operator's settings (az-opsd) may only narrow the pins: fewer
        # models, another order, or none. Refused settings mean no model.
        try:
            pins = narrow(pins, self.settings_reader(self.root / SETTINGS_FILE.lstrip("/")))
        except SettingsRefused:
            return "none", None, "model_settings_refused"
        if pins is None:
            return "none", None, "model_off_by_operator"
        transport, reason = open_transport(
            pins, unavailable=self.mio.MioModelUnavailable, schema_for=self.mio.schema_for,
            connection_factory=self.connection_factory)
        return "local", transport, reason

    def advise(self, row: dict) -> str:
        """Advise on one incident; returns the event type it recorded."""
        try:
            return self._advise(row)
        except AdviceLedgerFull:
            # Nothing more fits today; the incident is advised on a later day.
            self.seen.discard(row["incident_id"])
            self.full = True
            return "deferred"

    def _advise(self, row: dict) -> str:
        self.seen.add(row["incident_id"])
        ids = technique_ids_of(row)
        refs, knowledge_state = self._knowledge(ids)

        edge = self._offer("edge.incident_claim", edge_claim(row))
        if edge.reason == "fabric_unavailable":
            self.fabric_state = "unavailable"
            self._refuse(row, "fabric_unavailable")
            return ADVICE_REFUSED_EVENT
        self.fabric_state = "available"
        claims = [edge.record] if edge.admitted else []
        for ref in refs[:MAX_TECHNIQUES]:
            offered = self._offer("knowledge.lite_advisory", knowledge_claim(row["incident_id"], ref))
            if offered.admitted:
                claims.append(offered.record)
        if not claims:
            self._refuse(row, "claims_refused")
            return ADVICE_REFUSED_EVENT

        now = self.now()
        frame_payload = situation_frame(
            row, created_at=now, deadline_ms=int(TIMEOUT_S * 1000),
            techniques=[ref.technique_id for ref in refs], knowledge_state=knowledge_state)
        frame = self._offer("mio.situation_frame", frame_payload)
        if not frame.admitted:
            self._refuse(row, "frame_refused")
            return ADVICE_REFUSED_EVENT
        if self.mio is None:
            self._refuse(row, "mio_unavailable")
            return ADVICE_REFUSED_EVENT

        requested, transport, fallback = self._route()
        advisories = tuple(self.mio.KnowledgeLiteAdvisory(
            technique_id=ref.technique_id, name=ref.name, summary=ref.summary,
            claim_id=ref.claim_id, bundle_digest=ref.bundle_digest, freshness=ref.freshness,
            generation=str(ref.generation), as_of=ref.as_of, citation=ref.claim_id,
            source_citation=ref.citation, trust_check=ref.trust_check,
            revocation_status="clear") for ref in refs[:MAX_TECHNIQUES])
        kwargs = {"now": now, "knowledge_lite_advisories": advisories,
                  "knowledge_attempted": bool(ids)}
        mio_frame = _mio_frame(self.mio, row, now=now)
        route_used, model, digest = "none", None, None
        assistance = None
        if transport is not None:
            answered = self.mio.AssistantCore(model=transport).explain(mio_frame, **kwargs).to_dict()
            if answered.get("generation_method") == "model":
                assistance, route_used = answered, "local"
                model, digest, fallback = transport.last_model, transport.model_digest, None
            else:
                fallback = transport.failure_code or "model_answer_rejected"
        if assistance is None:
            assistance = self.mio.AssistantCore(model=None).explain(mio_frame, **kwargs).to_dict()

        projected = project_assistance(assistance)
        produced = self.now()
        result = self._offer("mio.advisory_result", advisory_result(
            row, frame_id=frame_payload["frame_id"], produced_at=produced, projected=projected,
            route_used=route_used, model=model, digest=digest, claims=claims,
            fallback_reason=fallback))
        if not result.admitted:
            self._refuse(row, "advisory_refused")
            return ADVICE_REFUSED_EVENT
        event = advice_event(
            row, generated_at=produced, projected=projected, route_requested=requested,
            route_used=route_used, model=model, digest=digest, fallback_reason=fallback,
            knowledge_state=knowledge_state, frame=frame, advisory=result)
        try:
            read_advice_event(event)
        except ValueError:
            self._refuse(row, "advice_refused")
            return ADVICE_REFUSED_EVENT
        self._append(event)
        self.advice = [*self.advice, event][-STATUS_LATEST:]
        return ADVICE_EVENT

    # -- the poll ------------------------------------------------------------

    def pending(self) -> list:
        """New incidents in the snapshot, oldest first; [] when it is unreadable."""
        try:
            fd = os.open(self.recent_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                raw = stream.read(RECENT_BYTES + 1)
        except OSError:
            return []
        recent = read_recent_incidents(raw)
        if recent is None:
            return []
        rows = [row for row in recent["incidents"] if row["incident_id"] not in self.seen]
        return list(reversed(rows))

    def poll(self) -> int:
        done = 0
        self.full = False
        for row in self.pending()[:PER_POLL]:
            if self.advise(row) == "deferred":
                break
            done += 1
        self.write_status()
        return done

    def status_value(self) -> dict:
        return status_snapshot(
            self.advice, written_at=self.clock(), pins=self.pins_state, fabric=self.fabric_state,
            ledger={"retention_days": RETENTION_DAYS, "retention_bytes": RETENTION_BYTES,
                    "head_sequence": self.ledger.head[0],
                    "segments": len(self.ledger.chain.segments(self.ledger.chain.boundary()))})

    def write_status(self) -> None:
        """The operator snapshot and the UI's byte-identical copy (ADR-0007).

        A missing leaf is not an error. A body the reader would refuse is
        not written; the UI's copy is removed rather than left looking current.
        """
        directory = self.status_path.parent
        if not directory.is_dir():
            return
        body = json.dumps(self.status_value(), sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode() + b"\n"
        if len(body) > STATUS_BYTES:
            return
        fd, name = tempfile.mkstemp(dir=directory, prefix=".status-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(body)
                os.fchmod(stream.fileno(), 0o640)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.status_path)
        finally:
            if os.path.exists(name):
                os.unlink(name)
        self.ui.write(body)


_STOP = False


def _stop(_signum, _frame) -> None:
    global _STOP
    _STOP = True


def main(argv=None, *, advisor: Advisor | None = None, sleep=time.sleep, cycles=None) -> int:
    """Poll until stopped. Takes no arguments: what it may use is installed state."""
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        print("az-mio-advised takes no arguments", file=sys.stderr)
        return 2
    if advisor is None:
        from .knowledge_client import lookup_context  # noqa: PLC0415

        advisor = Advisor(mio=load_mio(), knowledge_lookup=lookup_context,
                          ui_path=ui_copy_path("mio_advice_status"))
    advisor.open()
    signal.signal(signal.SIGTERM, _stop)
    count = 0
    while not _STOP and (cycles is None or count < cycles):
        advisor.poll()
        count += 1
        if cycles is None or count < cycles:
            sleep(POLL_S)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
