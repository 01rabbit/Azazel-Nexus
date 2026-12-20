"""Synthetic same-incident and M.I.O. advisory evidence checks."""
from dataclasses import dataclass

CANDIDATE = "b19461f732a33b5f9f16a27adf6128be12ab25f2"


@dataclass(frozen=True)
class Evidence:
    commit: str
    incident: str
    edge_alert_incident: str
    intake_incident: str
    explanation_incident: str
    status_incident: str
    ui_incident: str
    audit_incident: str
    edge_evidence_hash: str
    intake_evidence_hash: str
    explanation_evidence_hash: str
    status_evidence_hash: str
    ui_evidence_hash: str
    audit_evidence_hash: str
    audit_verified: bool
    web_port: int
    wan_denied: bool
    mio_incident: str
    mio_evidence_hash: str
    mio_verdict: str
    mio_model_free: bool
    mio_can_enforce: bool
    synthetic: bool


def review(e):
    """Validate linkage only; no operational R4 claim or automatic decision."""
    if not isinstance(e, Evidence) or e.commit != CANDIDATE or e.synthetic is not True:
        raise ValueError("identity")
    ids = (e.incident, e.edge_alert_incident, e.intake_incident,
           e.explanation_incident, e.status_incident, e.ui_incident,
           e.audit_incident, e.mio_incident)
    if not e.incident or len(set(ids)) != 1:
        raise ValueError("incident linkage")
    hashes = (e.edge_evidence_hash, e.intake_evidence_hash,
              e.explanation_evidence_hash, e.status_evidence_hash,
              e.ui_evidence_hash, e.audit_evidence_hash, e.mio_evidence_hash)
    if not hashes[0] or len(set(hashes)) != 1:
        raise ValueError("evidence linkage")
    if e.audit_verified is not True or e.web_port not in (80, 8080) or e.wan_denied is not True:
        raise ValueError("boundary")
    if (e.mio_verdict not in ("observe", "notify")
            or e.mio_model_free is not True or e.mio_can_enforce is not False):
        raise ValueError("M.I.O.")
    return {"incident": e.incident, "evidence_hash": hashes[0],
            "same_incident": True, "mio_advisory_only": True, "synthetic_only": True}
