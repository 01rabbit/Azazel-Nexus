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

from azazel_nexus.fabric_boundary import (
    identify_interface, interface_composite as composite, restore_commissioning_inputs,
)
from azazel_nexus.boot_id import read_current_boot_id
from azazel_nexus.grant_marker import EDGE_GATEWAY_UNIT as GATEWAY_UNIT

from .activation_markers import inspect_grant_marker

WATCH_UNIT = "azazel-observation-watch.service"
EDGE_UNIT = "azazel-edge-core.service"
TICKET_PATH = "run/azazel-activation/observation-ticket"
CREDENTIAL = Path("/run/credentials") / WATCH_UNIT / "observation-ticket"
TICKET_SCHEMA = "azazel-nexus/observation-ticket/1"
GATEWAY_WATCH_UNIT = "azazel-gateway-observation-watch.service"
GATEWAY_TICKET_PATH = "run/azazel-activation/gateway-observation-ticket"
GATEWAY_CREDENTIAL = Path("/run/credentials") / GATEWAY_WATCH_UNIT / "observation-ticket"
GATEWAY_TICKET_SCHEMA = "azazel-nexus/gateway-observation-ticket/1"
GATEWAY_ROLES = ("wan", "protected_wired", "protected_ap")


@dataclass(frozen=True)
class Binding:
    fields: tuple[int, ...]
    selector: str
    identity: str


def identity_tag(key: bytes, identity: tuple, fields: tuple[int, ...] | None = None) -> str:
    if fields is None:
        material = ["identity", identity]
    else:
        material = ["selector", fields, [identity[index] for index in fields]]
    return hmac.new(key, json.dumps(material, separators=(",", ":")).encode(),
                    hashlib.sha256).hexdigest()


def _seal_binding(key, inventory, selector):
    selected = identify_interface(inventory.interfaces, selector)
    selector = composite(selector)
    fields = tuple(index for index, value in enumerate(selector) if value is not None)
    return dict(fields=fields, selector=identity_tag(key, selector, fields),
                identity=identity_tag(key, composite(selected)))


def write_observation_ticket(evidence, root: Path, *, gateway: bool = False) -> None:
    """Publish one independently scoped handoff containing no raw identity."""
    unit = GATEWAY_UNIT if gateway else EDGE_UNIT
    marker = inspect_grant_marker(unit, root)
    if marker is None:
        raise ValueError("observation ticket requires the just-written route marker")
    context = restore_commissioning_inputs(json.loads(evidence.payload))
    inventory = context["inventory"]
    key = secrets.token_bytes(32)
    if gateway:
        topology = evidence.gateway_topology
        if (topology is None or topology != context.get("gateway_topology")
                or topology.bridge != "br0"):
            raise ValueError("signed gateway topology is unavailable")
        # A signed-absent protected Ethernet path (ADR-0026) is published as
        # null, so the watcher learns the absence from the signed topology.
        bindings = {role: None if getattr(topology, role) is None
                    else _seal_binding(key, inventory, getattr(topology, role))
                    for role in GATEWAY_ROLES}
    else:
        bindings = [_seal_binding(key, inventory, assignment.selector)
                    for assignment in context["topology_profile"].commissioned_assignments
                    if assignment.role == "observation"]
    ticket = dict(schema=GATEWAY_TICKET_SCHEMA if gateway else TICKET_SCHEMA,
                  boot_id=read_current_boot_id(), key=key.hex(),
                  bindings=bindings, grant_marker=list(marker))
    path = root / (GATEWAY_TICKET_PATH if gateway else TICKET_PATH)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as output:
        fd_path = Path(output.name)
        try:
            json.dump(ticket, output, separators=(",", ":"))
            output.flush()
            os.replace(fd_path, path)
        finally:
            fd_path.unlink(missing_ok=True)
