"""The observe-baseline generation tree: builder and verifier, nothing else (#206).

`docs/activation-observe-baseline.md` §3.2: an ordinary generation in
`/var/lib/azazel/generations` whose tree is exactly one canonical
`baseline.json` naming the exact unit list, the Edge pin and the SHA-256 of
each scoped unit file as installed. Its metadata is ordinary generation
metadata carrying the commissioning digest and evidence binding.

This module is pure. It does not measure installed files, publish, read the
store, verify an approval or grant anything; the measurement is supplied by
the caller, independently of the tree being checked. Since phase P4 the
activation pass calls it through `azazel_nexus_runtime.activation_pass`.

The tree is distinct from the other variants in both directions: it holds no
`bootstrap.json`, so the bootstrap verifier refuses it, and this verifier
refuses any tree that is not exactly its own single canonical file -- a
bootstrap tree, an arbitrary ordinary tree or a tree with one extra file.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
from typing import Mapping

from .activation_policy import ACTIVATION_UNIT_ALLOWLIST, EDGE_GATEWAY_UNIT
from .edge_package import BOUND_COMPONENTS, GATEWAY_PINS, PIN, EdgePin
from .generation import Generation, GenerationRefused, tree_digest
from .operator_store import _unique_object

__all__ = [
    "EDGE_CORE_UNIT",
    "EDGE_GATEWAY_UNIT",
    "OBSERVE_BASELINE_FILE",
    "OBSERVE_BASELINE_SCHEMA",
    "VerifiedObserveBaseline",
    "build_observe_baseline",
    "decode_observe_baseline",
    "edge_pin_digest",
    "evidence_commissioning_digest",
    "verify_observe_baseline",
]

OBSERVE_BASELINE_SCHEMA = "azazel-nexus/observe-baseline-generation/v1"
OBSERVE_BASELINE_FILE = "baseline.json"
_LIMIT = 65536
_UNIT_FILE_LIMIT = 1 << 20
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
EDGE_CORE_UNIT = "azazel-edge-core.service"



def _canonical(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()


def edge_pin_digest(pin: EdgePin = PIN) -> str:
    """SHA-256 over the canonical form of the reviewed Edge release pin.

    The pin carries no artifact digest of its own; this names the exact pin
    record (package, version, architecture, contracts, signed flag), so a
    baseline built against a different pin is a different baseline.
    """
    return "sha256:" + sha256(_canonical(asdict(pin))).hexdigest()


def evidence_commissioning_digest(evidence) -> str:
    """The `commissioning_digest` an observe-baseline generation and approval carry.

    The SHA-256 of the signed full commissioning proposal bytes
    (`CommissioningEvidence.payload`) that the protected evidence loader has
    just verified. The operator already holds and signed those bytes, so the
    digest discloses nothing new; raw inventory stays behind the HMAC
    `binding`. Publisher, request, install and the pass derive it the same way.
    """
    payload = getattr(evidence, "payload", None)
    if type(payload) is not bytes or not payload:
        raise GenerationRefused("verified commissioning evidence required")
    return "sha256:" + sha256(payload).hexdigest()


def _scope(units) -> list[str]:
    if (type(units) not in {list, tuple} or not units
            or any(type(unit) is not str for unit in units)
            or list(units) != sorted(set(units))
            or not set(units) <= set(ACTIVATION_UNIT_ALLOWLIST)):
        raise GenerationRefused("observe-baseline unit scope refused")
    return list(units)


def _components(value) -> dict:
    if (not isinstance(value, Mapping) or set(value) != set(BOUND_COMPONENTS)
            or any(type(digest) is not str or not _DIGEST.match(digest)
                   for digest in value.values())):
        raise GenerationRefused("edge-core scope requires the extracted component digests")
    return {name: value[name] for name in sorted(value)}


def baseline_package_pin(pin: dict) -> EdgePin:
    """Resolve signed pin metadata only against reviewed releases for this CPU."""
    for candidate in (PIN, GATEWAY_PINS[PIN.architecture]):
        if (pin["version"] == candidate.version
                and pin["contract_digest"] == edge_pin_digest(candidate)):
            return candidate
    raise GenerationRefused("observe-baseline Edge pin is unknown")


def _edge_pin(scope, package_digest, package_components, package_pin) -> dict:
    """The pin; the installed package and its extracted components exactly when
    edge-core is in scope."""
    gateway = GATEWAY_PINS[PIN.architecture]
    selected = package_pin if package_pin is not None else (gateway if EDGE_GATEWAY_UNIT in scope else PIN)
    if (selected not in (PIN, gateway)
            or (EDGE_GATEWAY_UNIT in scope and selected != gateway)
            or (not {EDGE_CORE_UNIT, EDGE_GATEWAY_UNIT}.intersection(scope) and selected != PIN)):
        raise GenerationRefused("Edge release does not support the scoped units")
    pin = {"version": selected.version, "contract_digest": edge_pin_digest(selected)}
    if {EDGE_CORE_UNIT, EDGE_GATEWAY_UNIT}.intersection(scope):
        if type(package_digest) is not str or not _DIGEST.match(package_digest):
            raise GenerationRefused("edge-core scope requires the installed package digest")
        pin["package_digest"] = package_digest
        pin["components"] = _components(package_components)
    elif package_digest is not None or package_components is not None:
        raise GenerationRefused("package digest is forbidden without edge-core in scope")
    return pin


def _document(units, unit_files: Mapping[str, bytes], package_digest,
              package_components=None, package_pin=None) -> dict:
    scope = _scope(units)
    snapshot = dict(unit_files)
    if set(snapshot) != set(scope) or any(
        type(data) is not bytes or not 0 < len(data) <= _UNIT_FILE_LIMIT
        for data in snapshot.values()
    ):
        raise GenerationRefused("observe-baseline unit files must match the scope exactly")
    return {
        "schema": OBSERVE_BASELINE_SCHEMA,
        "units": scope,
        "edge_pin": _edge_pin(scope, package_digest, package_components, package_pin),
        "unit_files": {unit: "sha256:" + sha256(snapshot[unit]).hexdigest() for unit in scope},
    }


def build_observe_baseline(
    *, units, unit_files: Mapping[str, bytes], package_digest: str | None = None,
    package_components: Mapping[str, str] | None = None,
    package_pin: EdgePin | None = None,
) -> dict[str, bytes]:
    """The complete tree for `GenerationStore.create`; nothing is written here.

    `unit_files` maps each scoped unit name to the bytes of its installed unit
    file, measured by the caller. Exactly the scoped units, no others.
    `package_digest` is the installed Edge archive digest from its manifest
    (the value `edge_package` compares); required exactly when edge-core is
    in scope, so the operator's signature over the generation digest binds
    one specific Edge package. `package_components` maps each of
    `edge_package.BOUND_COMPONENTS` (the extracted binary and redirect policy
    the unit uses) to its SHA-256, under the same rule, so the signature also
    binds the files that actually run. Both are forbidden otherwise.
    """
    return {OBSERVE_BASELINE_FILE: _canonical(
        _document(units, unit_files, package_digest, package_components, package_pin))}


@dataclass(frozen=True)
class VerifiedObserveBaseline:
    """Tree shape and byte integrity against supplied measurements only."""

    generation: int
    digest: str
    units: tuple[str, ...]


def decode_observe_baseline(raw: bytes) -> dict:
    """Decode one canonical baseline document without expected inputs."""
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= _LIMIT:
            raise GenerationRefused("observe-baseline size refused")
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        if (type(document) is not dict
                or set(document) != {"schema", "units", "edge_pin", "unit_files"}
                or document["schema"] != OBSERVE_BASELINE_SCHEMA):
            raise GenerationRefused("observe-baseline fields refused")
        scope = _scope(document["units"])
        pin, files = document["edge_pin"], document["unit_files"]
        pin_fields = {"version", "contract_digest"}
        if {EDGE_CORE_UNIT, EDGE_GATEWAY_UNIT}.intersection(scope):
            pin_fields |= {"package_digest", "components"}
        if (type(pin) is not dict or set(pin) != pin_fields
                or type(pin["version"]) is not str
                or any(type(pin[name]) is not str or not _DIGEST.match(pin[name])
                       for name in pin_fields - {"version", "components"})
                or ("components" in pin_fields
                    and _components(pin["components"]) != pin["components"])):
            raise GenerationRefused("observe-baseline edge pin refused")
        if (type(files) is not dict or set(files) != set(scope)
                or any(type(value) is not str or not _DIGEST.match(value)
                       for value in files.values())):
            raise GenerationRefused("observe-baseline unit digests refused")
        if _canonical(document) != raw:
            raise GenerationRefused("observe-baseline is not canonical")
        return document
    except Exception:
        raise GenerationRefused("observe-baseline document refused") from None


def verify_observe_baseline(
    *, generation: Generation, files: Mapping[str, bytes],
    units, unit_files: Mapping[str, bytes], package_digest: str | None = None,
    package_components: Mapping[str, str] | None = None,
    package_pin: EdgePin | None = None,
) -> VerifiedObserveBaseline:
    """Compare a stored tree with independently supplied scope and measurements.

    `generation` comes from the ordinary store's verified metadata, `files` is
    its tree, `units` the policy scope, `unit_files` a fresh measurement of
    the installed unit files and `package_digest` the installed Edge archive
    digest (exactly when edge-core is in scope). Any difference refuses. A match establishes that
    the tree describes these bytes; it is not an approval or a health signal.

    The commissioning digest and evidence binding in `generation` are not
    re-derived here: binding them to the current commissioning evidence is the
    store's and the activation controller's job, as for every ordinary
    generation. This only requires that a binding is present.
    """
    try:
        if type(generation) is not Generation:
            raise GenerationRefused("ordinary generation metadata required")
        if generation.commissioning_evidence_binding is None:
            raise GenerationRefused("observe-baseline generation needs its evidence binding")
        snapshot = dict(files)
        if set(snapshot) != {OBSERVE_BASELINE_FILE}:
            raise GenerationRefused("observe-baseline tree must hold only baseline.json")
        raw = snapshot[OBSERVE_BASELINE_FILE]
        document = decode_observe_baseline(raw)
        pin = package_pin if package_pin is not None else baseline_package_pin(document["edge_pin"])
        expected = _document(units, unit_files, package_digest, package_components, pin)
        if document["edge_pin"] != expected["edge_pin"]:
            raise GenerationRefused("observe-baseline edge pin differs")
        if document["units"] != expected["units"]:
            raise GenerationRefused("observe-baseline unit scope differs")
        if document["unit_files"] != expected["unit_files"]:
            raise GenerationRefused("observe-baseline unit file digest differs")
        if raw != _canonical(expected):
            raise GenerationRefused("observe-baseline differs")
        if tree_digest(snapshot) != generation.digest:
            raise GenerationRefused("observe-baseline tree digest differs")
        return VerifiedObserveBaseline(generation.number, generation.digest, tuple(expected["units"]))
    except Exception:
        raise GenerationRefused("observe-baseline generation refused") from None
