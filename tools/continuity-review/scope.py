"""Review-only overlap analysis. No ambient authority, network or persistent state."""
from dataclasses import dataclass
from enum import Enum

from management_path import Epoch, Sample, Window, admission, positive, valid_epoch
from continuity import Evidence


class Protocol(Enum):
    TCP = 1
    UDP = 2


@dataclass(frozen=True)
class Endpoint:
    # IDs are synthetic, local to one epoch. A transport tuple is not a principal.
    ingress: int
    service: int
    protocol: Protocol
    port: int
    dependencies: frozenset[int]


@dataclass(frozen=True)
class Inventory:
    epoch: Epoch
    observed: int
    expires: int
    complete: bool
    authenticated: bool
    management: tuple[Endpoint, ...]
    defense: tuple[Endpoint, ...]


def valid_endpoint(e):
    return (type(e) is Endpoint and positive(e.ingress) and positive(e.service)
            and type(e.protocol) is Protocol and positive(e.port) and e.port <= 65535
            and type(e.dependencies) is frozenset and 0 < len(e.dependencies) <= 64
            and all(map(positive, e.dependencies)))


def identity(e):
    return e.ingress, e.protocol, e.port


def binding(admin, target):
    """Ordered protected and defended identities plus exact dependency sets."""
    def key(e):
        return (e.ingress, e.service, e.protocol.value, e.port,
                len(e.dependencies), *sorted(e.dependencies))
    return key(admin) + key(target)


def matches(raw, expected):
    return type(raw) is tuple and len(raw) == len(expected) and all(map(positive, raw)) and raw == expected


def classify(inv, target, w):
    if (type(inv) is not Inventory or type(w) is not Window or not valid_epoch(inv.epoch)
            or not valid_epoch(w.epoch) or inv.epoch != w.epoch
            or inv.complete is not True or inv.authenticated is not True):
        return "inventory_unverified"
    if (not all(map(positive, (inv.observed, w.now, w.expires, inv.expires)))
            or not inv.observed <= w.now < w.expires <= inv.expires
            or inv.expires - inv.observed > 60):
        return "inventory_stale"
    if not valid_endpoint(target):
        return "invalid_target"
    for group in (inv.management, inv.defense):
        if type(group) is not tuple or not 0 < len(group) <= 64 or not all(map(valid_endpoint, group)):
            return "inventory_incomplete"
    endpoints = inv.management + inv.defense
    if len({identity(e) for e in endpoints}) != len(endpoints):
        return "inventory_conflict"
    if any(identity(target) == identity(m) for m in inv.management):
        return "management_excluded"
    if target not in inv.defense:
        return "unknown_target"
    if type(w.protected) is not frozenset or type(w.affected) is not frozenset:
        return "dependency_mismatch"
    if not all(map(positive, w.protected | w.affected)):
        return "dependency_mismatch"
    if any(target.ingress == m.ingress or target.service == m.service
           or not target.dependencies.isdisjoint(m.dependencies) for m in inv.management):
        return "common_failure_domain"
    if (w.protected != frozenset().union(*(m.dependencies for m in inv.management))
            or w.affected != target.dependencies):
        return "dependency_mismatch"
    return "separate_scope"


@dataclass(frozen=True)
class Proposal:
    target: Endpoint
    protected_endpoint: Endpoint
    evidence: Evidence
    expected_owner: int = 0
    expected_task: int = 0


def evaluate(inv, target, w, samples, proposal):
    scope = classify(inv, target, w)
    if scope != "separate_scope":
        return scope
    if (type(proposal) is not Proposal or not valid_endpoint(proposal.target)
            or proposal.target != target or not valid_endpoint(proposal.protected_endpoint)
            or proposal.protected_endpoint not in inv.management):
        return "scope_mismatch"
    evidence = proposal.evidence
    if type(evidence) is not Evidence:
        return "unknown"
    expected = binding(proposal.protected_endpoint, target)
    if (not matches(w.scope, expected) or not matches(evidence.scope, expected)
            or type(samples) is not tuple or len(samples) != 7
            or any(type(s) is not Sample or not matches(s.scope, expected) for s in samples)):
        return "scope_mismatch"
    if evidence.live_rule is not False:
        return "reconcile_first"
    if evidence.protected_path is not False:
        return "management_excluded"
    stage = admission(evidence, w, samples)
    return "candidate_only" if stage == "prerequisites_only" else stage
