"""Socket admission for OS-owned, socket-activated management services."""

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
