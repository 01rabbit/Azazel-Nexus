"""Synthetic acceptance expectations for #653. Never reads or changes OS policy."""
from dataclasses import dataclass
from enum import Enum


class Ingress(Enum):
    WAN = "wan"
    PROTECTED = "protected"


@dataclass(frozen=True)
class Sample:
    family: int
    ingress: Ingress
    local: bool
    original_tcp: int
    final_tcp: int
    translated: bool
    owned_web_lease: bool = False


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def expected(sample, other_management=()):
    """Classify one inbound original-direction TCP sample, never authorize it."""
    if (type(sample) is not Sample or type(sample.family) is not int
            or sample.family not in (4, 6) or type(sample.ingress) is not Ingress
            or type(other_management) is not tuple or not all(map(_port, other_management))
            or not _port(sample.original_tcp) or not _port(sample.final_tcp)
            or any(type(v) is not bool for v in (
                sample.local, sample.translated, sample.owned_web_lease))):
        return "unverified"
    old, new = sample.original_tcp, sample.final_tcp
    if not sample.translated and old != new:
        return "unverified"
    if not sample.local:
        return "outside_local_scope"
    management = {22, 8443, *other_management}
    listeners = {12222, 18080}
    if management.intersection(listeners | {80, 8080}):
        return "inventory_conflict"
    if sample.ingress == Ingress.PROTECTED:
        if old in management:
            if sample.translated or sample.owned_web_lease:
                return "management_interference"
            return "require_pinned_session"
        if new in management or new in listeners or old in listeners:
            return "require_block"
        return "outside_local_scope"
    if old in management or new in management or old in listeners or new == 12222:
        return "require_block"
    if new == 18080:
        if old in (80, 8080) and sample.translated and sample.owned_web_lease:
            return "require_independent_web_check"
        return "require_block"
    if sample.owned_web_lease:
        return "unverified"
    return "outside_local_scope"
