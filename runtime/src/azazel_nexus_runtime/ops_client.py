"""The UI's side of the operations socket (ADR-0028 D2).

Its own module, apart from `ui_serve`: the UI module only adopts the loopback
listener systemd passes and makes no socket of its own
(`tests/unit/test_runtime_boundary.py`). This one makes exactly one kind:
an `AF_UNIX` stream connection to `ops_contract.OPS_SOCKET`, a fixed path,
one request and one reply per connection. It names no internet family and
takes no path or address from a request.
"""

from __future__ import annotations

import json
import socket
import struct
import time

from . import ops_contract

__all__ = ["OpsClient"]


class OpsClient:
    """One request to `az-opsd` over its Unix socket, and its answer's code.

    The frame is `transport`'s: four bytes of big-endian length, then JSON.
    Any failure to reach the service or read a well-formed answer is
    `ops_unavailable`; a code the contract does not know is the same.
    """

    TIMEOUT_S = 8.0
    MAX_REPLY = 64 * 1024

    def __init__(self, path: str = ops_contract.OPS_SOCKET):
        self.path = path

    def request(self, verb: str, arguments: dict, context: dict) -> dict:
        body = json.dumps({"verb": verb, "arguments": arguments, "context": context},
                          sort_keys=True, separators=(",", ":")).encode("utf-8")
        deadline = time.monotonic() + self.TIMEOUT_S
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.TIMEOUT_S)
                connection.connect(self.path)
                connection.sendall(struct.pack("!I", len(body)) + body)
                # One request per connection: the service reads to the end.
                connection.shutdown(socket.SHUT_WR)
                header = self._read(connection, 4, deadline)
                (length,) = struct.unpack("!I", header)
                if not 0 < length <= self.MAX_REPLY:
                    return {"code": "ops_unavailable"}
                reply = json.loads(self._read(connection, length, deadline).decode("utf-8"))
        except (OSError, ValueError, struct.error):
            return {"code": "ops_unavailable"}
        if (not isinstance(reply, dict) or type(reply.get("code")) is not str
                or reply["code"] not in ops_contract.RESULT_SENTENCES_JA):
            return {"code": "ops_unavailable"}
        return reply

    @staticmethod
    def _read(connection, size: int, deadline: float) -> bytes:
        data = bytearray()
        while len(data) < size:
            left = deadline - time.monotonic()
            if left <= 0:
                raise OSError("ops reply deadline")
            connection.settimeout(left)
            part = connection.recv(size - len(data))
            if not part:
                raise OSError("ops reply truncated")
            data.extend(part)
        return bytes(data)
