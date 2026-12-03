"""The read adapter that connects `operator_view` to the status read model (S-04).

`operator_view.build_view` is a pure function of facts. This module is the
one place that gathers those facts for `status`:

    read adapter (here) -> versioned status section (`operator_view`)
                        -> UI projection (`ui_model`)

What it reads, each read-only and each through an existing reader:

* the Core reserve record (`core_reserve.load_reserve`, HG-05);
* the M.I.O. entry service's operator snapshot, already read for the status
  view (its recorded ceiling).

**It never writes, imports, admits, hashes an artifact or calls a daemon.**
A source the reading account may not open is said so: the section names the
access word for each input (`readable`, `absent`, `permission_denied`,
`refused`, `not_read`, ...), and `operator_view` turns an unread input into
a row that says *not read* -- never into absent or zero.

There is no model store input, catalog, import stage or admission gate any
more: the local model path left with ADR-0016, and an older build's model
store on disk is never read. There is no remote consent row or input
either: it left with the remote route (ADR-0014, PR3b).

**Versioning (M23).** The section carries its own schema,
`azazel-nexus/status-view/operator-view/3`, inside `status-view/4`. A field
added to it is additive (readers copy by allowlist and ignore what they do
not list); a field removed or a word whose meaning changes is a new major
version, which a reader of the old one refuses rather than misreads. `/2`
removed `inputs.remote_consent` with the remote route (ADR-0014, PR3b). `/3`
removed `inputs.model_store`, `admission_build_switch`, `models_omitted`,
the catalog and import sections and four of the five operations, and the
provider row now carries the one code `no_provider_in_build` (ADR-0016).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

__all__ = ["SCHEMA", "ACCESS_WORDS", "read_section"]

SCHEMA = "azazel-nexus/status-view/operator-view/3"

#: What reading each input came to.
ACCESS_WORDS = frozenset({"readable", "absent", "permission_denied", "refused", "not_read",
                          "stale", "not_recorded", "unsigned", "invalid", "unreadable"})

#: The inputs whose state decides what the section can say.
DECISIVE_INPUTS = ("core_reserve", "mio_entry_record")

#: entryd's recorded ceiling (CapabilityState) -> the profile it came from
#: (`mio_capability.read_capability`'s own table, read backwards).
_CEILING_PROFILE = {"CORE": "core", "LITE": "local-only", "FULL": "fastest-permitted"}


def _root(root) -> Path:
    return Path(os.environ.get("AZAZEL_ROOT", "/")) if root is None else Path(root)


def _access_of(exc: BaseException) -> str:
    if isinstance(exc, PermissionError):
        return "permission_denied"
    if isinstance(exc, FileNotFoundError):
        return "absent"
    cause = exc.__cause__ or exc.__context__
    if isinstance(cause, PermissionError):
        return "permission_denied"
    return "refused"


def _reserve(path: Path):
    """`(access, measured)`; `measured` is `None` unless the record was read."""

    from .core_reserve import load_reserve

    try:
        return ("readable", load_reserve(path) is not None)
    except Exception as exc:  # noqa: BLE001 - a fixed word, never the text
        access = _access_of(exc)
        if access == "absent":
            return "absent", False
        return access, None


def _entryd(mio_status_section) -> tuple[str, Optional[str]]:
    """`(access, profile)` from entryd's snapshot section, as read."""

    if not isinstance(mio_status_section, dict):
        return "not_read", None
    snapshot = mio_status_section.get("snapshot")
    if snapshot is None:
        return "absent", None
    if mio_status_section.get("freshness") != "fresh":
        return "stale", None
    if not snapshot.get("recorded") or snapshot.get("record_uncertain") is not False:
        return "not_recorded", None
    return "readable", _CEILING_PROFILE.get(snapshot.get("ceiling"))


def _disk(storage_section):
    """`(total MiB, free MiB)` of the state filesystem, as status measured it.

    Taken from the storage section (`operator_snapshots.read_storage`), so the
    screen and the storage table never show two measurements of one disk.
    """
    locations = {entry.get("label"): entry for entry in
                 (storage_section or {}).get("locations") or () if isinstance(entry, dict)}
    for label in ("state_root",):
        entry = locations.get(label) or {}
        total, free = entry.get("total_bytes"), entry.get("available_bytes")
        if entry.get("status") == "measured" and type(total) is int and type(free) is int:
            return total // (1024 * 1024), free // (1024 * 1024)
    return None, None


def read_section(*, usable_mib: Optional[int], mio_status_section=None, storage_section=None,
                 root=None, reserve_path: Optional[Path] = None) -> dict:
    """The `operator_view` status section. Reads only; never raises."""

    try:
        return _read_section(usable_mib=usable_mib, mio_status_section=mio_status_section,
                             storage_section=storage_section, root=root,
                             reserve_path=reserve_path)
    except Exception:  # noqa: BLE001 - presentation only; status continues
        return {"schema": SCHEMA, "status": "unavailable", "reason_code": "internal_error"}


def _read_section(*, usable_mib, mio_status_section, storage_section, root,
                  reserve_path) -> dict:
    from .mio_profile import MioProfile
    from .operator_view import NodeResources, ViewFacts, build_view

    base = _root(root)
    reserve_file = (reserve_path if reserve_path is not None
                    else base / "var/lib/azazel/run/core-reserve.json")
    reserve_access, reserve_measured = _reserve(reserve_file)
    entryd_access, profile_word = _entryd(mio_status_section)
    total, free = _disk(storage_section)
    resources = NodeResources(usable_mib=usable_mib, disk_total_mib=total, disk_free_mib=free)
    profile = MioProfile(profile_word) if profile_word is not None else None
    facts = ViewFacts(profile=profile, reserve_measured=reserve_measured, resources=resources)
    document = build_view(facts).as_document()
    json.dumps(document, allow_nan=False)
    inputs = {"core_reserve": reserve_access, "mio_entry_record": entryd_access}
    unread = sorted(name for name in DECISIVE_INPUTS if inputs[name] != "readable"
                    and not (name == "core_reserve" and inputs[name] == "absent"))
    cognition = next(s for s in document["sections"] if s["key"] == "cognition")
    provider = next(r for r in cognition["rows"] if r["axis"] == "provider_state")
    return {
        "schema": SCHEMA,
        # `read` only when every input was read; otherwise `partial`, which
        # the UI shows as unknown with the inputs it could not read.
        "status": "read" if not unread else "partial",
        "reason_code": None if not unread else "inputs_not_all_read",
        "inputs": inputs,
        "unread_inputs": unread,
        "provider": {"state": provider["value"], "reason_codes": provider["reason_codes"]},
        "status_sentence": document["status_sentence"],
        "sections": document["sections"],
        "operations": document["operations"],
        "source": {"kind": "read_adapter", "reader": "operator_view_source.read_section",
                   "writes": "none"},
    }
