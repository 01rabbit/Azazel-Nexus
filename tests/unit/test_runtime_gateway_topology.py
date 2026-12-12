"""Exercise the read-only gateway topology adapter on a synthetic sysfs tree."""

import pytest

from azazel_nexus_runtime.gateway_topology import read_gateway_topology


@pytest.fixture
def topology(tmp_path):
    devices = tmp_path / "devices"
    net = tmp_path / "class" / "net"
    net.mkdir(parents=True)
    ports = {}
    links = {}
    for index, name in enumerate(("upstream", "wired", "radio", "br0"), 1):
        parent = devices / ("virtual" if name == "br0" else f"physical-{index}")
        port = parent / "net" / name
        port.mkdir(parents=True)
        (port / "ifindex").write_text(str(index))
        (port / "type").write_text("1")
        (port / "flags").write_text("0x1")
        (port / "carrier").write_text("1")
        if name != "br0":
            (port / "device").symlink_to(parent)
        (net / name).symlink_to(port)
        ports[name] = port
        links[name] = (index, "synthetic" if name != "br0" else None)
    bridge = ports["br0"]
    (bridge / "bridge").mkdir()
    (bridge / "brif").mkdir()
    for name in ("wired", "radio"):
        port = ports[name]
        (port / "brport").mkdir()
        (port / "master").symlink_to(bridge)
        (bridge / "brif" / name).symlink_to(port / "brport")
    (ports["radio"] / "phy80211").symlink_to(devices)
    return ports, links, net, devices


def read(topology, mode=lambda index: "ap" if index == 3 else "station"):
    _, links, net, devices = topology
    return read_gateway_topology("upstream", "wired", "radio", links,
                                 net=net, devices=devices, interface_mode=mode)


def test_exact_bridge_members_with_ethernet_or_wireless_wan(topology):
    ports, _, _, devices = topology
    assert read(topology) == 4
    (devices / "phy-upstream").mkdir()
    (ports["upstream"] / "phy80211").symlink_to(devices / "phy-upstream")
    assert read(topology) == 4


def test_refuses_one_radio_as_both_wan_station_and_protected_ap(topology):
    """ADR-0026: the upstream station and the protected AP are different radios."""
    ports, _, _, devices = topology
    (ports["upstream"] / "phy80211").symlink_to(devices)
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read(topology)


def _without_wired(topology):
    ports, links, net, devices = topology
    bridge = ports["br0"]
    (bridge / "brif" / "wired").unlink()
    (ports["wired"] / "master").unlink()
    (ports["wired"] / "carrier").write_text("0")
    return ports, links, net, devices


def read_without_wired(topology, mode=lambda index: "ap" if index == 3 else "station"):
    _, links, net, devices = topology
    return read_gateway_topology("upstream", None, "radio", links,
                                 net=net, devices=devices, interface_mode=mode)


def test_a_signed_absent_wired_path_needs_br0_to_hold_the_ap_alone(topology):
    """ADR-0026: with no protected Ethernet signed, br0 is the AP and nothing else."""
    topology = _without_wired(topology)
    assert read_without_wired(topology) == 4
    ports, _, _, devices = topology
    (devices / "phy-upstream").mkdir()
    (ports["upstream"] / "phy80211").symlink_to(devices / "phy-upstream")
    assert read_without_wired(topology) == 4


def test_an_unsigned_wired_port_in_br0_is_a_changed_bridge(topology):
    # The fixture's wired port is still a member: not signed, so refused.
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read_without_wired(topology)


def test_a_signed_absent_wired_path_still_needs_wan_carrier_and_the_ap_mode(topology):
    ports, _, _, _ = _without_wired(topology)
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read_without_wired(topology, mode=lambda _: "station")
    (ports["upstream"] / "carrier").write_text("0")
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read_without_wired(topology)


def test_a_signed_wired_path_still_needs_its_carrier(topology):
    ports, _, _, _ = topology
    (ports["wired"] / "carrier").write_text("0")
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read(topology)


@pytest.mark.parametrize("condition", ["extra", "detached", "wan_enslaved", "bad_idx", "wrong_type", "ap_down"])
def test_refuses_changed_gateway_paths(topology, condition):
    ports, links, _, _ = topology
    bridge = ports["br0"]
    if condition == "extra":
        (bridge / "brif" / "other").symlink_to(ports["upstream"])
    elif condition == "detached":
        (ports["wired"] / "master").unlink()
    elif condition == "wan_enslaved":
        (ports["upstream"] / "master").symlink_to(bridge)
    elif condition == "bad_idx":
        links["radio"] = links["wired"]
    elif condition == "wrong_type":
        (ports["upstream"] / "type").write_text("772")
    else:
        (ports["radio"] / "flags").write_text("0x0")
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read(topology)


def test_refuses_wireless_station_as_protected_ap(topology):
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read(topology, mode=lambda _: "station")


@pytest.mark.parametrize("name", ["upstream", "wired", "radio", "br0"])
def test_requires_each_selected_path_and_bridge_to_be_admin_up(topology, name):
    ports, _, _, _ = topology
    (ports[name] / "flags").write_text("0x1000")
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read(topology)


@pytest.mark.parametrize("name", ["upstream", "wired"])
def test_requires_wan_and_wired_carrier(topology, name):
    ports, _, _, _ = topology
    (ports[name] / "carrier").write_text("0")
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read(topology)


@pytest.mark.parametrize("modes", [{1: "ap", 3: "ap"}, {1: "ap", 3: "station"}])
def test_rejects_ap_as_wireless_wan_and_interchanged_modes(topology, modes):
    ports, _, _, devices = topology
    (ports["upstream"] / "phy80211").symlink_to(devices)
    with pytest.raises(ValueError, match="commissioned gateway topology unavailable"):
        read(topology, mode=modes.__getitem__)
