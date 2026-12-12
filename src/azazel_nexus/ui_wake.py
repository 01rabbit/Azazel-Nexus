"""Start the socket-activated operator UI by opening one loopback connection.

`azazel-ui.socket` listens on `127.0.0.1:8443`; systemd starts
`azazel-ui.service` on the first connection, and the UI publishes its first
login code as it starts. After a reboot nothing has connected yet, so
`azazel-nexus ui-login` would find only the previous boot's expired code.
`wake_ui` opens one TCP connection to that loopback port, sends nothing and
closes it, which is all socket activation needs.

This is the one module in the package that imports `socket`
(`tests/unit/test_boundary_static.py` names it). It adds no privilege: every
local account can already connect to that port (that is why the UI asks for a
login at all), and the console launcher does the same since ADR-0028 D7. It
connects to `127.0.0.1` only, never binds or listens, and sends no byte.
"""

from __future__ import annotations

import os
import socket
from typing import Optional

__all__ = ["UI_HOST", "UI_PORT", "ui_port", "wake_ui"]

UI_HOST = "127.0.0.1"

#: `azazel-ui.socket`'s `ListenStream` port (`hardening.UI_LISTEN_STREAM`).
UI_PORT = 8443


def ui_port(environ=None) -> Optional[int]:
    """The UI's port: `AZAZEL_UI_PORT` (as the launcher reads it) or 8443.

    `None` for a value that is not a port number. The host is never
    configurable, so the variable can only name another loopback port.
    """

    value = (os.environ if environ is None else environ).get("AZAZEL_UI_PORT")
    if value is None or value == "":
        return UI_PORT
    if not (value.isascii() and value.isdigit() and len(value) <= 5):
        return None
    port = int(value)
    return port if 0 < port < 65536 else None


def wake_ui(port: int, timeout: float = 2.0) -> bool:
    """Open and close one connection to `127.0.0.1:port`; `True` if it connected."""

    try:
        with socket.create_connection((UI_HOST, port), timeout=timeout):
            return True
    except OSError:
        return False
