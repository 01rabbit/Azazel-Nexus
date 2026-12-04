"""Compare a verified gateway record with the owner-pinned audit receipt."""

from __future__ import annotations

import hashlib
import re

from azazel_nexus.edge_package import BOUND_COMPONENTS

from .evidence import _json, refusal, require

RECEIPT_SCHEMA = "azazel-nexus/first-light-audit-receipt/v1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_REVISION = re.compile(r"[0-9a-f]{40}")
_NOMINATION = re.compile(r"[0-9a-f]{32}")
_AUDIT_REF = re.compile(
    r"https://github\.com/01rabbit/Azazel/blob/[0-9a-f]{40}/docs/first-light-audit/index\.json"
)


def _matches(pattern: re.Pattern, value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def accept_gateway_candidate(record: dict, payload: bytes, current_digest: str) -> None:
    """Compare an already attested, contract-valid gateway HG-07 record.

    The caller must obtain the current digest from the series owner, independent
    of the trial and receipt files.
    """
    require(_matches(_DIGEST, current_digest)
            and current_digest == "sha256:" + hashlib.sha256(payload).hexdigest(),
            "audit receipt differs from the trusted current digest")
    try:
        receipt = _json(payload)
    except RecursionError:
        raise refusal("invalid audit receipt JSON") from None
    require(set(receipt) == {
        "schema", "status", "profile", "architecture", "nomination_id", "audit_closure_ref",
        "source_revision", "archive_digest", "component_digests", "generation_digest",
        "activation_context_digest",
    } and receipt["schema"] == RECEIPT_SCHEMA
        and receipt["status"] == "closed"
        and receipt["profile"] == "nexus-gateway-cp313"
        and receipt["architecture"] == "amd64"
        and _matches(_NOMINATION, receipt["nomination_id"])
        and _matches(_AUDIT_REF, receipt["audit_closure_ref"]),
        "closed First Light gateway audit receipt required")
    components = receipt["component_digests"]
    require(_matches(_REVISION, receipt["source_revision"])
            and _matches(_DIGEST, receipt["archive_digest"])
            and _matches(_DIGEST, receipt["generation_digest"])
            and _matches(_DIGEST, receipt["activation_context_digest"])
            and isinstance(components, dict)
            and set(components) == set(BOUND_COMPONENTS)
            and all(_matches(_DIGEST, value) for value in components.values()),
            "complete nominated Edge package and approval generation required")

    binding = record.get("first_light")
    require(isinstance(binding, dict)
            and set(binding) == {"audit_receipt_digest", "source_revision", "activation_context_digest"}
            and binding["audit_receipt_digest"] == current_digest,
            "signed gateway trial does not bind the current audit receipt")
    require(binding["source_revision"] == receipt["source_revision"],
            "gateway Edge source revision differs from the nominated candidate")
    observations = record["observations"]
    package = observations["package"]
    require(package["archive_digest"] == receipt["archive_digest"]
            and package["component_digests"] == components,
            "gateway Edge package differs from the nominated candidate")
    require(all(snapshot["generation_digest"] == receipt["generation_digest"]
                for snapshot in observations["phases"].values()),
            "gateway approval generation differs from the nominated candidate")
    require(binding["activation_context_digest"] == receipt["activation_context_digest"],
            "gateway commissioned activation context differs from the nominated candidate")
