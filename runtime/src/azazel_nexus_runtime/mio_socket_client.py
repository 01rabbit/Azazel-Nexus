"""Bounded AF_UNIX exchange with the model-free reference service.

There is no locald client: locald was removed with ADR-0016, and the fast
assessment runs in the entry service's own process. Reply text is never
copied to the route ledger. Framing follows the existing bootstrap clients;
server ownership and kernel credentials follow repin_confirmation._exchange.
"""

from __future__ import annotations

import grp
import json
import pwd
import socket
import time

from azazel_nexus.local_advisory import read_reference

from .bootstrap_audit_client import _pairs, _read_exact, _set_remaining_timeout
from .mio_fast_degraded import fast_assessment_degraded
from .principal import peer_credentials, verify_socket
from .runtime_paths import socket_group, socket_path
from .protocol import Refusal
from .transport import _HEADER, MAX_FRAME_BYTES

__all__ = ["PROBE_MAX_S", "ReferenceSocketClient", "ServiceRefused", "_exchange",
           "fast_assessment_degraded"]

_REFUSALS = frozenset(r.value for r in Refusal)


class ServiceRefused(ValueError):
    """The peer answered with a declared refusal reason; text stays fixed.

    A ValueError so existing callers keep treating it as any refusal; the
    reason lets a forwarder tell a verdict from a failed delivery.
    """

    def __init__(self, refusal: str) -> None:
        super().__init__("M.I.O. service refused")
        self.refusal = refusal


def _exchange(
    leaf: str, account: str, verb: str, arguments: dict, *,
    payload: dict | None = None, deadline_s: float = 0.5,
) -> dict:
    if type(deadline_s) not in {int, float} or not 0 < deadline_s <= 60:
        raise ValueError("M.I.O. deadline refused")
    deadline = time.monotonic() + deadline_s
    path = socket_path(leaf)
    uid = pwd.getpwnam(account).pw_uid
    gid = grp.getgrnam(socket_group(leaf)).gr_gid
    verify_socket(path, expected_uid=uid, expected_gid=gid)
    document = {"verb": verb, "arguments": arguments}
    if payload is not None:
        document["event"] = payload
    raw = json.dumps(document).encode()
    if len(raw) > MAX_FRAME_BYTES:
        raise ValueError("M.I.O. request bound refused")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        _set_remaining_timeout(connection, deadline)
        connection.connect(str(path))
        pid, peer_uid, _ = peer_credentials(connection)
        if peer_uid != uid or pid <= 0:
            raise ValueError("M.I.O. peer refused")
        _set_remaining_timeout(connection, deadline)
        connection.sendall(_HEADER.pack(len(raw)) + raw)
        connection.shutdown(socket.SHUT_WR)
        (size,) = _HEADER.unpack(_read_exact(connection, _HEADER.size, deadline))
        if not 0 < size <= MAX_FRAME_BYTES:
            raise ValueError("M.I.O. response bound refused")
        response = json.loads(
            _read_exact(connection, size, deadline).decode(), object_pairs_hook=_pairs
        )
        _set_remaining_timeout(connection, deadline)
        if connection.recv(1):
            raise ValueError("M.I.O. trailing response refused")
    if (type(response) is dict and set(response) == {"ok", "refusal"}
            and response["ok"] is False and response["refusal"] in _REFUSALS):
        raise ServiceRefused(response["refusal"])
    if (type(response) is not dict or set(response) != {"ok", "result"}
            or response["ok"] is not True or type(response["result"]) is not dict):
        raise ValueError("M.I.O. service refused")
    return response["result"]


#: The longest a readiness observation may take. A request that observes
#: passes a smaller bound: observation time comes out of its one deadline.
#: There is no locald probe any more (ADR-0016); the bound still sizes the
#: capability sample the entry service takes.
PROBE_MAX_S = 0.5


class ReferenceSocketClient:
    """The model-free reference service (`mio_referenced`); never a model verb.

    Returns `(document, None)` or `(None, reason)`, where `reason` is a fixed
    word. The deadline is the caller's remaining share of the request's one
    deadline, measured on the same monotonic clock; a document that arrives
    at or after it is discarded, never attached late.
    """

    def __init__(self, *, clock=time.monotonic) -> None:
        self._clock = clock

    def reference(self, frame: dict, *, deadline_at: float) -> tuple[dict | None, str | None]:
        from .mio_referenced import ACCOUNT, REFERENCE_DEADLINE_MS, REFERENCE_REASONS

        remaining_ms = min(REFERENCE_DEADLINE_MS, int((deadline_at - self._clock()) * 1000))
        if remaining_ms <= 0:
            return None, "deadline"
        try:
            reply = _exchange(
                "mio-reference", ACCOUNT, "mio.reference", {"deadline_ms": remaining_ms},
                payload=frame, deadline_s=remaining_ms / 1000,
            )
        except ServiceRefused:
            return None, "reference_refused"
        except Exception:  # noqa: BLE001 - optional reference; never the request's failure
            return None, "reference_service_unavailable"
        if self._clock() >= deadline_at:
            return None, "deadline"
        if (set(reply) == {"outcome", "reason"} and reply["outcome"] == "unavailable"
                and reply["reason"] in REFERENCE_REASONS):
            return None, reply["reason"]
        if set(reply) != {"outcome", "reference"} or reply["outcome"] != "reference":
            return None, "reference_refused"
        try:
            return read_reference(reply["reference"]), None
        except Exception:  # noqa: BLE001 - a malformed reference is no reference
            return None, "reference_refused"

