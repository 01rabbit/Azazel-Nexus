"""Read the running gateway topology without changing link or wireless state."""

from pathlib import Path
import re

from .wireless_mode import read_interface_mode

_SYSFS_NET = Path("/sys/class/net")
_SYSFS_DEVICES = Path("/sys/devices")
_BRIDGE = "br0"
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")
_REFUSAL = "commissioned gateway topology unavailable"


def _interface_path(net, devices, name, index):
    if not _NAME.fullmatch(name) or name in {".", ".."}:
        raise ValueError(_REFUSAL)
    entry = net / name
    target = entry.resolve(strict=True)
    if not entry.is_symlink() or not target.is_relative_to(devices):
        raise ValueError(_REFUSAL)
    if target.name != name or (target / "ifindex").read_text().strip() != str(index):
        raise ValueError(_REFUSAL)
    return target


def read_gateway_topology(
    wan_name, wired_name, ap_name, links, *, net=_SYSFS_NET, devices=_SYSFS_DEVICES,
    interface_mode=read_interface_mode,
) -> int:
    """Return br0's ifindex for three already resolved physical role names."""
    try:
        names = (wan_name, wired_name, ap_name, _BRIDGE)
        indexes = tuple(links[name][0] for name in names)
        if (len(set(indexes)) != 4 or any(type(index) is not int or index < 1 for index in indexes)
                or any(not links[name][1] for name in names[:3])):
            raise ValueError(_REFUSAL)
        wan, wired, ap, bridge = (
            _interface_path(net, devices, name, index)
            for name, index in zip(names, indexes, strict=True)
        )
        for port in (wan, wired, ap):
            device = port / "device"
            if (not device.is_symlink() or not device.resolve(strict=True).is_relative_to(devices)
                    or (port / "type").read_text().strip() != "1"):
                raise ValueError(_REFUSAL)
        if (not (bridge / "bridge").is_dir() or (bridge / "bridge").is_symlink()
                or (wan / "master").is_symlink() or (wan / "master").exists()
                or (wired / "phy80211").is_symlink() or (wired / "phy80211").exists()
                or not (ap / "phy80211").is_symlink()
                or not (ap / "phy80211").resolve(strict=True).is_relative_to(devices)):
            raise ValueError(_REFUSAL)
        wan_phy = wan / "phy80211"
        if (wan_phy.is_symlink() or wan_phy.exists()) and (
            not wan_phy.is_symlink() or not wan_phy.resolve(strict=True).is_relative_to(devices)
            or interface_mode(indexes[0]) != "station"
        ):
            raise ValueError(_REFUSAL)
        members = bridge / "brif"
        entries = {entry.name: entry for entry in members.iterdir()}
        if members.is_symlink() or set(entries) != {wired_name, ap_name}:
            raise ValueError(_REFUSAL)
        for port in (wired, ap):
            entry = entries[port.name]
            master = port / "master"
            if (not entry.is_symlink() or entry.resolve(strict=True) != port / "brport"
                    or not master.is_symlink() or master.resolve(strict=True) != bridge):
                raise ValueError(_REFUSAL)
        if any(not int((port / "flags").read_text().strip(), 16) & 1
               for port in (wan, wired, ap, bridge)):
            raise ValueError(_REFUSAL)
        if any((port / "carrier").read_text().strip() != "1" for port in (wan, wired)):
            raise ValueError(_REFUSAL)
        if interface_mode(indexes[2]) != "ap":
            raise ValueError(_REFUSAL)
        return indexes[3]
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        raise ValueError(_REFUSAL) from None
