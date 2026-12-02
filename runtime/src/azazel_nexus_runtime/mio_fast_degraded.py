"""The fixed, model-free degraded fast-assistance payload.

Its own module so that the fast core (`mio_fast_assistance`) and the model
host can build it without importing the socket client, which reads the model
admission constant, or the shared M.I.O. package.
"""

from __future__ import annotations

import secrets
from enum import Enum


class FullNodeContextStatus(str, Enum):
    """Whether Full Node Context was consulted for this assessment.

    The Knowledge Context broker was removed on 2026-12-02 (PR2 of the
    first-light clean-up), so nothing in this build queries it: every
    assessment reports `not_queried`, or `unavailable` where the explainer's
    record says so. The two other words stay readable for existing records.
    """

    NOT_QUERIED = "not_queried"
    RECEIVED = "received"
    UNAVAILABLE = "unavailable"


__all__ = ["FullNodeContextStatus", "fast_assessment_degraded"]


def fast_assessment_degraded(status: str) -> dict:
    """Fixed model-free degradation payload for an absent/late reply."""
    if status not in {"timeout", "unavailable", "rejected"}:
        status = "unavailable"
    trace_id = f"mio-{secrets.token_hex(8)}-1"
    return {"schema_version": "mio.assistance.v1", "trace_id": trace_id,
            "frame_id": trace_id + ":frame", "generation_method": "static_reference",
            "state": "dependency_unavailable",
            "observations": [], "hypotheses": [], "unknowns": ["Fast assessment unavailable"],
            "next_checks": [], "knowledge": [], "handoff": None, "reasoning_trace": [],
            "dependency_outcome": {"knowledge": status, "deception": "absent"},
            }
