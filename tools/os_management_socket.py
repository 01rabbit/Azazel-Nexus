"""Socket admission for OS-owned, socket-activated management services."""

from pathlib import Path
import re
import socket

from tools.os_guard_controller import Unsafe


def require_protected(listener, port):
    """Check the actual inherited listener before handing it to a service."""
    if (type(port) is not int or not 1 <= port <= 65535
            or port in (80, 8080, 12222, 18080)
            or listener.family not in (socket.AF_INET, socket.AF_INET6)
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) != socket.IPPROTO_TCP
            or listener.getsockname()[1] != port
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16) != b"br0\x00"):
        raise Unsafe("unprotected management listener")


def check_dropins(unit_dir, expected):
    """Validate a staged systemd directory against the reviewed socket inventory."""
    root = Path(unit_dir)
    template = (Path(__file__).resolve().parents[1] /
                "packaging/review/os-guard/protected-socket.conf").read_bytes()
    if (type(expected) is not tuple or not expected or root.is_symlink()
            or not root.is_dir() or any(type(unit) is not str or not re.fullmatch(
                r"[A-Za-z0-9_][A-Za-z0-9_.@-]*\.socket", unit) for unit in expected)
            or len(set(expected)) != len(expected)):
        raise Unsafe("invalid socket inventory")
    required = {root / (unit + ".d") / "protected-socket.conf" for unit in expected}
    if set(root.rglob("protected-socket.conf")) != required:
        raise Unsafe("missing or misplaced management drop-in")
    for path in required:
        if (path.parent.is_symlink() or path.is_symlink() or not path.is_file()
                or set(path.parent.iterdir()) != {path}
                or path.read_bytes() != template):
            raise Unsafe("untrusted management drop-in")
