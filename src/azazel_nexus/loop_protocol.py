"""The linked loop's record protocol (ADR-0030 D2), managed without authority.

Edge decides and enforces. Knowledge Lite informs, M.I.O. advises, the decoy
answers what Edge redirected, and Nexus observes, records, explains and
shows. The records that cross between those parts are Azazel-Fabric contract
records; Fabric owns their shape and canonical bytes and leaves routing,
admission, versioning and audit to the product. This module is that product
half, written as data:

- `RECORD_CLASSES` is closed. A class names its pinned Fabric model, its
  producer, the one destination an admitted record may go to, and the
  authority word the record must carry. No destination is an Edge path, an
  intake write path, the explainer's ledger or the operations service; the
  only destination is the M.I.O. advice ledger, which nothing reads back into
  a decision.
- `admit` refuses, with a fixed word: an unknown class, a declared class that
  is not routed yet, a missing or different Fabric, a wire version other than
  the pinned model's, a record the model refuses, and an authority or claim
  source other than the class's. It never repairs a record.
- Every admission and refusal is an audit event (`Admission.audit_event`),
  which the caller appends to its hash-chained ledger.

Nothing here decides anything about a network, a source or a response; an
admitted record is a description that someone may read.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from azazel_nexus.fabric_boundary import validate_loop_record

__all__ = [
    "ADMISSION_EVENT",
    "DESTINATIONS",
    "RECORD_CLASSES",
    "REFUSALS",
    "Admission",
    "RecordClass",
    "admit",
]

#: The one place an admitted loop record may go (ADR-0030 D1, D2).
MIO_ADVICE_LEDGER = "mio_advice_ledger"
DESTINATIONS = frozenset({MIO_ADVICE_LEDGER})

#: The audit event type of every admission and refusal.
ADMISSION_EVENT = "loop.record"

#: Every refusal `admit` can give. `fabric_boundary.LOOP_REFUSALS` are three
#: of them; the rest are the registry's own.
REFUSALS = (
    "unknown_record_class",
    "record_class_not_routed",
    "fabric_unavailable",
    "unknown_schema_version",
    "record_invalid",
    "authority_refused",
    "claim_source_refused",
)


@dataclass(frozen=True)
class RecordClass:
    """One kind of record that may cross between the loop's parts."""

    name: str
    #: A key of `fabric_boundary.LOOP_MODELS`.
    fabric_model: str
    producer: str
    destination: str
    #: The value the record's own `authority` field must have; None for a
    #: model without one (a `Claim` takes its authority from the `ClaimSet`
    #: that carries it, which Fabric pins to `descriptive_only`).
    authority: str | None
    #: For a `Claim`, the only `source` it may carry.
    claim_source: str | None = None
    #: False for a class that is declared and refused until its gap closes.
    routed: bool = True
    #: Why a declared class is not routed (ADR-0030 F2, F4).
    not_routed_because: str = ""

    def __post_init__(self) -> None:
        if self.destination not in DESTINATIONS:
            raise ValueError(f"{self.name}: {self.destination!r} is not a loop destination")
        if self.authority not in (None, "descriptive_only", "advisory_only"):
            raise ValueError(f"{self.name}: a loop record carries no authority")
        if self.routed == bool(self.not_routed_because):
            raise ValueError(f"{self.name}: a class is routed, or says why it is not")


RECORD_CLASSES: dict[str, RecordClass] = {c.name: c for c in (
    RecordClass(
        "edge.incident_claim", "Claim",
        producer="azazel-mio-advised.service (from the explainer's validated Edge incident)",
        destination=MIO_ADVICE_LEDGER, authority=None,
        claim_source="deterministic_core"),
    RecordClass(
        "knowledge.lite_advisory", "Claim",
        producer="azazel-knowledge-lited.service (verified Lite row)",
        destination=MIO_ADVICE_LEDGER, authority=None,
        claim_source="knowledge_advisory"),
    RecordClass(
        "mio.situation_frame", "SituationFrame",
        producer="azazel-mio-advised.service",
        destination=MIO_ADVICE_LEDGER, authority="descriptive_only"),
    RecordClass(
        "mio.advisory_result", "AdvisoryResult",
        producer="azazel-mio-advised.service (M.I.O. AssistantCore)",
        destination=MIO_ADVICE_LEDGER, authority="advisory_only"),
    # Declared, refused until their gaps close (ADR-0030 D2). Their producer
    # (the Edge-directed decoy, ADR-0029) and Edge's redirect decision reach
    # Nexus in their own formats today; a record of either is refused here
    # rather than mapped onto a Fabric model with invented identifiers.
    RecordClass(
        "deception.contact", "InteractionObservation",
        producer="azazel-decoy.service (ADR-0029)",
        destination=MIO_ADVICE_LEDGER, authority="descriptive_only", routed=False,
        not_routed_because="ADR-0030 F4 and ADR-0029 D6 intake"),
    RecordClass(
        "edge.redirect_decision", "Claim",
        producer="Azazel-Edge",
        destination=MIO_ADVICE_LEDGER, authority=None,
        claim_source="deterministic_core", routed=False,
        not_routed_because="ADR-0030 F2"),
)}


@dataclass(frozen=True)
class Admission:
    """The outcome of offering one record to the loop."""

    record_class: str
    admitted: bool
    #: Empty exactly when admitted; else one of `REFUSALS`.
    reason: str
    schema_version: str | None = None
    #: SHA-256 of Fabric's canonical bytes for the validated record.
    digest: str | None = None
    destination: str | None = None
    #: Fabric's own JSON dump of the validated record.
    record: Any = None

    def audit_event(self) -> dict:
        """The ledger event for this admission or refusal (no record body)."""
        return {
            "event_type": ADMISSION_EVENT,
            "record_class": self.record_class if self.record_class in RECORD_CLASSES else "unknown",
            "admitted": self.admitted,
            "reason": self.reason,
            "schema_version": self.schema_version,
            "digest": self.digest,
            "destination": self.destination,
        }


def admit(record_class: str, payload: Any) -> Admission:
    """Offer one record to the loop; it is admitted whole or refused."""

    spec = RECORD_CLASSES.get(record_class) if type(record_class) is str else None
    if spec is None:
        return Admission(str(record_class)[:64], False, "unknown_record_class")
    if not spec.routed:
        return Admission(spec.name, False, "record_class_not_routed")
    checked = validate_loop_record(spec.fabric_model, payload)
    if not checked.ok:
        return Admission(spec.name, False, checked.reason)
    record = checked.record
    if record.get("authority") != spec.authority:
        return Admission(spec.name, False, "authority_refused", checked.schema_version)
    if spec.claim_source is not None and record.get("source") != spec.claim_source:
        return Admission(spec.name, False, "claim_source_refused", checked.schema_version)
    return Admission(spec.name, True, "", checked.schema_version, checked.digest,
                     spec.destination, record)
