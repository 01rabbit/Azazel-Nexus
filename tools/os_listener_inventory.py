"""Read-only Linux TCP listener coverage for the independent OS supervisor."""

from dataclasses import dataclass
import os
from pathlib import Path
import socket

from tools.os_guard_controller import Unsafe
from tools.os_management_socket import require_protected


@dataclass(frozen=True)
class Endpoint:
    unit: str
    port: int
    family: int
    loopback_ui: bool = False


UI = Endpoint("azazel-ui.socket", 8443, socket.AF_INET, True)


def _snapshot():
    rows = set()
    for family, filename in ((socket.AF_INET, "tcp"), (socket.AF_INET6, "tcp6")):
        with (Path("/proc/thread-self/net") / filename).open("rt", encoding="ascii") as data:
            header = next(data, "").split()
            if header[:4] != ["sl", "local_address", "rem_address" if family == socket.AF_INET
                              else "remote_address", "st"] or "inode" not in header:
                raise Unsafe("unrecognized TCP table")
            for line in data:
                columns = line.split()
                if len(columns) < 10:
                    raise Unsafe("partial TCP table")
                if columns[3] != "0A":
                    continue
                port = int(columns[1].rsplit(":", 1)[1], 16)
                inode = int(columns[9])
                row = family, port, inode
                if not inode or row in rows:
                    raise Unsafe("ambiguous TCP listener")
                rows.add(row)
    return rows


def check_listeners(management, expected, inherited):
    """Require complete, static inventory and actual socket objects in this netns."""
    if (type(management) is not tuple or type(expected) is not tuple
            or type(inherited) is not dict or not expected
            or any(type(port) is not int or not 1 <= port <= 65535 for port in management)
            or not {22, 8443} <= set(management)
            or len(set(management)) != len(management)
            or any(type(item) is not Endpoint or type(item.port) is not int
                   or type(item.unit) is not str or not item.unit.endswith(".socket")
                   or item.family not in (socket.AF_INET, socket.AF_INET6)
                   or type(item.loopback_ui) is not bool for item in expected)
            or UI not in expected or {item.port for item in expected} != set(management)
            or len(set(expected)) != len(expected) or set(inherited) != set(expected)):
        raise Unsafe("incomplete management inventory")
    before = _snapshot()
    verified = set()
    for item in expected:
        sock = inherited[item]
        if sock.family != item.family:
            raise Unsafe("listener family mismatch")
        if item.loopback_ui or item.unit == UI.unit:
            if (item != UI or sock.getsockname() != ("127.0.0.1", 8443)
                    or sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                    or sock.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) != socket.IPPROTO_TCP
                    or sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
                    or sock.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16)
                    not in (b"", b"lo\x00")):
                raise Unsafe("UI must stay on IPv4 loopback")
        else:
            require_protected(sock, item.port)
        verified.add((item.family, item.port, os.fstat(sock.fileno()).st_ino))
    after = _snapshot()
    if (len(verified) != len(expected)
            or any({r for r in snap if r[1] in management} != verified
                   for snap in (before, after))):
        raise Unsafe("missing, changing or unbound management listener")
