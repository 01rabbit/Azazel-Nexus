"""Read the kernel's nl80211 interface type with two fixed get requests."""

import socket
import struct

from .netlink import NetlinkMalformed, _HEADER, _RTATTR, _messages, _sequence

_GENERIC = struct.Struct("BBH")
_U16 = struct.Struct("H")
_U32 = struct.Struct("I")
_CONTROL = 16
_CTRL_CMD_GETFAMILY = 3
_CTRL_CMD_NEWFAMILY = 1
_CTRL_ATTR_FAMILY_NAME = 2
_CTRL_ATTR_FAMILY_ID = 1
_NL80211_CMD_GET_INTERFACE = 5
_NL80211_CMD_NEW_INTERFACE = 7
_NL80211_ATTR_IFINDEX = 3
_NL80211_ATTR_IFTYPE = 5
_NL80211_IFTYPE_STATION = 2
_NL80211_IFTYPE_AP = 3
_WIFI_MODES = {_NL80211_IFTYPE_STATION: "station", _NL80211_IFTYPE_AP: "ap"}


def _get(connection, family, command, response, attribute, value, version):
    sequence = _sequence()
    size = _RTATTR.size + len(value)
    body = (_GENERIC.pack(command, version, 0) + _RTATTR.pack(size, attribute)
            + value + bytes(-size % 4))
    connection.send(_HEADER.pack(_HEADER.size + len(body), family, 1, sequence, 0) + body)
    packet, _, flags, sender = connection.recvmsg(8192)
    if sender != (0, 0) or flags & socket.MSG_TRUNC:
        raise ValueError("wireless kernel reply unavailable")
    (reply_family, reply_flags, reply_sequence, port, payload), = _messages(packet)
    if (reply_family != family or reply_flags & 0x12 or reply_sequence != sequence
            or port != connection.getsockname()[0] or len(payload) < _GENERIC.size
            or _GENERIC.unpack_from(payload)[0] != response):
        raise ValueError("wireless kernel reply unavailable")
    attributes = {}
    offset = _GENERIC.size
    while offset < len(payload):
        size, kind = _RTATTR.unpack_from(payload, offset)
        end = offset + size
        if size < _RTATTR.size or end > len(payload) or kind in attributes:
            raise ValueError("wireless kernel reply unavailable")
        attributes[kind] = payload[offset + _RTATTR.size:end]
        offset += (size + 3) & ~3
    return attributes


def read_interface_mode(index: int) -> str:
    """Return an allowed wireless mode bound to this ifindex by the kernel."""
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as connection:
            connection.bind((0, 0))
            connection.settimeout(0.2)
            family = _get(connection, _CONTROL, _CTRL_CMD_GETFAMILY, _CTRL_CMD_NEWFAMILY,
                          _CTRL_ATTR_FAMILY_NAME, b"nl80211\0", 2)
            (family_id,) = _U16.unpack(family[_CTRL_ATTR_FAMILY_ID])
            if not _CONTROL < family_id < 1024:
                raise ValueError("wireless family unavailable")
            fields = _get(connection, family_id, _NL80211_CMD_GET_INTERFACE,
                          _NL80211_CMD_NEW_INTERFACE, _NL80211_ATTR_IFINDEX, _U32.pack(index), 1)
            if _U32.unpack(fields[_NL80211_ATTR_IFINDEX]) != (index,):
                raise ValueError("wireless mode unavailable")
            (mode,) = _U32.unpack(fields[_NL80211_ATTR_IFTYPE])
            return _WIFI_MODES[mode]
    except (KeyError, NetlinkMalformed, OSError, struct.error, ValueError):
        raise ValueError("wireless mode unavailable") from None
