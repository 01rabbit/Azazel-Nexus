"""Root-to-observer handoff derived only from the verified boot admission."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path

from azazel_nexus.fabric_boundary import identify_interface, restore_commissioning_inputs
from azazel_nexus.boot_id import read_current_boot_id

from .activation_markers import inspect_grant_marker

WATCH_UNIT = "azazel-observation-watch.service"
EDGE_UNIT = "azazel-edge-core.service"
TICKET_PATH = "run/azazel-activation/observation-ticket"
CREDENTIAL = Path("/run/credentials") / WATCH_UNIT / "observation-ticket"
TICKET_SCHEMA = "azazel-nexus/observation-ticket/1"


@dataclass(frozen=True)
class Binding:
    fields: tuple[int, ...]
    selector: str
    identity: str


def composite(value) -> tuple:
    from azazel_fabric.provisioning_contracts import interface_composite_key

    return interface_composite_key(value)


def identity_tag(key: bytes, identity: tuple, fields: tuple[int, ...] | None = None) -> str:
    if fields is None:
        material = ["identity", identity]
    else:
        material = ["selector", fields, [identity[index] for index in fields]]
    return hmac.new(key, json.dumps(material, separators=(",", ":")).encode(),
                    hashlib.sha256).hexdigest()


def write_observation_ticket(evidence, root: Path) -> None:
    """Publish no raw identity and no persistent commissioning secret."""
    marker = inspect_grant_marker(EDGE_UNIT, root)
    if marker is None:
        raise ValueError("observation ticket requires the just-written Edge marker")
    context = restore_commissioning_inputs(json.loads(evidence.payload))
    topology = context["topology_profile"]
    inventory = context["inventory"]
    key = secrets.token_bytes(32)
    bindings = []
    for assignment in topology.commissioned_assignments:
        if assignment.role != "observation":
            continue
        selected = identify_interface(inventory.interfaces, assignment.selector)
        selector = composite(assignment.selector)
        fields = tuple(index for index, value in enumerate(selector) if value is not None)
        bindings.append(dict(fields=fields, selector=identity_tag(key, selector, fields),
                             identity=identity_tag(key, composite(selected))))
    ticket = dict(schema=TICKET_SCHEMA, boot_id=read_current_boot_id(), key=key.hex(),
                  bindings=bindings, grant_marker=list(marker))
    path = root / TICKET_PATH
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as output:
        fd_path = Path(output.name)
        try:
            json.dump(ticket, output, separators=(",", ":"))
            output.flush()
            os.replace(fd_path, path)
        finally:
            fd_path.unlink(missing_ok=True)
