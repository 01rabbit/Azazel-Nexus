"""Read the kernel's nl80211 interface type with two fixed get requests.

`read_ap_radio` reads what the console's access point card shows (ADR-0028,
owner 2026-12-12) with the same two get requests and one station dump: the
interface type, the channel, its width and the transmit power, and how many
stations are associated. Every request is a get; nothing is set. A station's
address is in the dump the kernel sends and is never read: only the number
of stations is kept.
"""

from __future__ import annotations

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
_NL80211_ATTR_WIPHY_FREQ = 38
_NL80211_ATTR_WIPHY_TX_POWER_LEVEL = 98
_NL80211_ATTR_CHANNEL_WIDTH = 159
_NL80211_CMD_GET_STATION = 17
_NL80211_CMD_NEW_STATION = 19
_NLM_F_REQUEST = 1
_NLM_F_DUMP = 0x300
_NLM_F_DUMP_INTR = 0x10
_NLMSG_ERROR = 2
_NLMSG_DONE = 3
#: More stations than one access point serves is a reply this reader refuses.
_MAX_STATIONS = 512
#: `enum nl80211_chan_width` to MHz; 80+80 is shown as its total.
_WIDTH_MHZ = {0: 20, 1: 20, 2: 40, 3: 80, 4: 160, 5: 160, 6: 5, 7: 10, 13: 320}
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


def _family(connection) -> int:
    family = _get(connection, _CONTROL, _CTRL_CMD_GETFAMILY, _CTRL_CMD_NEWFAMILY,
                  _CTRL_ATTR_FAMILY_NAME, b"nl80211\0", 2)
    (family_id,) = _U16.unpack(family[_CTRL_ATTR_FAMILY_ID])
    if not _CONTROL < family_id < 1024:
        raise ValueError("wireless family unavailable")
    return family_id


def _station_count(connection, family_id: int, index: int) -> int:
    """How many stations the kernel lists for this interface. Addresses are not read."""
    sequence = _sequence()
    size = _RTATTR.size + _U32.size
    body = (_GENERIC.pack(_NL80211_CMD_GET_STATION, 1, 0) + _RTATTR.pack(size, _NL80211_ATTR_IFINDEX)
            + _U32.pack(index))
    connection.send(_HEADER.pack(_HEADER.size + len(body), family_id, _NLM_F_REQUEST | _NLM_F_DUMP,
                                 sequence, 0) + body)
    port = connection.getsockname()[0]
    count = 0
    for _ in range(_MAX_STATIONS + 2):
        packet, _, flags, sender = connection.recvmsg(65536)
        if sender != (0, 0) or flags & socket.MSG_TRUNC:
            raise ValueError("wireless kernel reply unavailable")
        for kind, message_flags, message_sequence, message_port, payload in _messages(packet):
            if (message_sequence != sequence or message_port != port
                    or message_flags & _NLM_F_DUMP_INTR or kind == _NLMSG_ERROR):
                raise ValueError("wireless kernel reply unavailable")
            if kind == _NLMSG_DONE:
                return count
            if (kind != family_id or len(payload) < _GENERIC.size
                    or _GENERIC.unpack_from(payload)[0] != _NL80211_CMD_NEW_STATION):
                raise ValueError("wireless kernel reply unavailable")
            count += 1
            if count > _MAX_STATIONS:
                raise ValueError("wireless kernel reply unavailable")
    raise ValueError("wireless kernel reply unavailable")


def channel_of(freq_mhz: int) -> tuple[int, str] | None:
    """`(channel, band)` for a centre frequency in MHz, or None."""
    if freq_mhz == 2484:
        return 14, "2.4 GHz"
    if 2412 <= freq_mhz <= 2472 and (freq_mhz - 2407) % 5 == 0:
        return (freq_mhz - 2407) // 5, "2.4 GHz"
    if 5955 <= freq_mhz <= 7115 and (freq_mhz - 5950) % 5 == 0:
        return (freq_mhz - 5950) // 5, "6 GHz"
    if 5160 <= freq_mhz <= 5885 and (freq_mhz - 5000) % 5 == 0:
        return (freq_mhz - 5000) // 5, "5 GHz"
    return None


def radio_fields(fields: dict) -> dict:
    """The shown values from a GET_INTERFACE reply's attributes. Pure."""
    (mode,) = _U32.unpack(fields[_NL80211_ATTR_IFTYPE])
    out = {"mode": _WIFI_MODES.get(mode, "other"), "freq_mhz": None, "channel": None, "band": None,
           "width_mhz": None, "txpower_dbm": None}
    if _NL80211_ATTR_WIPHY_FREQ in fields:
        (freq,) = _U32.unpack(fields[_NL80211_ATTR_WIPHY_FREQ])
        out["freq_mhz"] = freq
        channel = channel_of(freq)
        if channel:
            out["channel"], out["band"] = channel
    if _NL80211_ATTR_CHANNEL_WIDTH in fields:
        (width,) = _U32.unpack(fields[_NL80211_ATTR_CHANNEL_WIDTH])
        out["width_mhz"] = _WIDTH_MHZ.get(width)
    if _NL80211_ATTR_WIPHY_TX_POWER_LEVEL in fields:
        (mbm,) = struct.unpack("i", fields[_NL80211_ATTR_WIPHY_TX_POWER_LEVEL])
        if -10000 <= mbm <= 10000:
            out["txpower_dbm"] = mbm / 100
    return out


def read_ap_radio(index: int) -> dict:
    """The access point radio's mode, channel, width, power and station count.

    Raises ValueError when the kernel's reply cannot be read. `stations` is
    None when only the station dump failed.
    """
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as connection:
            connection.bind((0, 0))
            connection.settimeout(0.2)
            family_id = _family(connection)
            fields = _get(connection, family_id, _NL80211_CMD_GET_INTERFACE,
                          _NL80211_CMD_NEW_INTERFACE, _NL80211_ATTR_IFINDEX, _U32.pack(index), 1)
            if _U32.unpack(fields[_NL80211_ATTR_IFINDEX]) != (index,):
                raise ValueError("wireless mode unavailable")
            out = radio_fields(fields)
            try:
                out["stations"] = _station_count(connection, family_id, index)
            except (NetlinkMalformed, OSError, struct.error, ValueError):
                out["stations"] = None
            return out
    except (KeyError, NetlinkMalformed, OSError, struct.error, ValueError):
        raise ValueError("wireless radio unavailable") from None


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
