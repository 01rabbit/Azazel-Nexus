"""ADR-0026: a gateway whose protected Ethernet port is signed absent.

The absence is an explicit, signed value (JSON null) and never an inference;
a three-path gateway signed before the change keeps its bytes and digests.
"""

import hashlib
import json
from types import SimpleNamespace

import pytest

from azazel_nexus.commissioning import (
    CommissioningRecord, CommissioningRefused, GatewayDraft, OPTIONAL_GATEWAY_ROLE,
)
from azazel_nexus.commissioning_draft import DraftRefused, _decode_draft, draft_bytes
from azazel_nexus.inventory import IDENTITY_FIELDS
from azazel_nexus_runtime import observation_watch as watch
from azazel_nexus_runtime.activation_markers import MarkerIdentity


def _composite(**fields):
    base = dict.fromkeys(IDENTITY_FIELDS)
    base.update(fields)
    return tuple(sorted(base.items()))


# Synthetic identities only: locally administered addresses, no real hardware.
WAN = _composite(bus_path="pci-0000:00:01.0", permanent_mac="02:00:00:00:00:01", pci_id="8086:0001",
                 driver="e1000e")
WIRED = _composite(bus_path="pci-0000:00:02.0", permanent_mac="02:00:00:00:00:02", pci_id="8086:0002",
                   driver="e1000e")
AP = _composite(bus_path="usb-1-1:1.0", permanent_mac="02:00:00:00:00:03", usb_vid_pid="0bda:8812",
                driver="rtl88xxau", wireless_phy="phy-synthetic")
WIFI_WAN = _composite(bus_path="usb-1-2:1.0", permanent_mac="02:00:00:00:00:04", usb_vid_pid="0bda:8179",
                      driver="r8188eu", wireless_phy="phy-wan")
PROFILES = ("hardware", "resource", "topology")
AT = "2026-12-11T00:00:00Z"

# Computed with the build before ADR-0026 from the same synthetic three-path
# draft. They must not move: an earlier signed gateway keeps its meaning.
THREE_PATH_RECORD_DIGEST = "sha256:b81dc02da845e2adaf901152ec2b88eb696f1bd1c6e7103e0ba4179d8170df69"
THREE_PATH_DOCUMENT_SHA256 = "a370afdce1a4f0340f6870cb98b0a2f343b26ce05e66ee94c3bf3bab071f64ce"
THREE_PATH_DRAFT_SHA256 = "5aa7c8651cc0a9e5492ec32996c27a324ee8c492eb87aaf8d89ba578e81ab62c"


def _record(draft):
    return CommissioningRecord((), PROFILES, AT, draft)


def test_a_three_path_gateway_keeps_its_document_and_digests():
    draft = GatewayDraft(wan=WAN, protected_wired=WIRED, protected_ap=AP)
    document = json.dumps(draft.document(), sort_keys=True, separators=(",", ":"))
    assert hashlib.sha256(document.encode()).hexdigest() == THREE_PATH_DOCUMENT_SHA256
    assert _record(draft).digest() == THREE_PATH_RECORD_DIGEST
    assert hashlib.sha256(draft_bytes(_record(draft))).hexdigest() == THREE_PATH_DRAFT_SHA256
    assert draft.wired_signed and set(draft.paths()) == {"wan", "protected_wired", "protected_ap"}


def test_the_signed_absence_is_an_explicit_null_and_not_a_path():
    draft = GatewayDraft(wan=WIFI_WAN, protected_wired=None, protected_ap=AP)
    assert not draft.wired_signed
    assert set(draft.paths()) == {"wan", "protected_ap"}
    document = draft.document()
    assert OPTIONAL_GATEWAY_ROLE in document and document[OPTIONAL_GATEWAY_ROLE] is None
    three = GatewayDraft(wan=WIFI_WAN, protected_wired=WIRED, protected_ap=AP)
    assert _record(draft).digest() != _record(three).digest()


def test_the_wired_choice_has_no_default():
    with pytest.raises(TypeError):
        GatewayDraft(wan=WAN, protected_ap=AP)


@pytest.mark.parametrize("paths", [
    dict(wan=None, protected_wired=WIRED, protected_ap=AP),
    dict(wan=WAN, protected_wired=WIRED, protected_ap=None),
    dict(wan=None, protected_wired=None, protected_ap=AP),
    dict(wan=AP, protected_wired=None, protected_ap=AP),
    dict(wan=WAN, protected_wired=None, protected_ap=WIRED),
])
def test_only_the_wired_path_may_be_absent_and_the_rest_stay_distinct(paths):
    with pytest.raises(CommissioningRefused):
        GatewayDraft(**paths)


def test_one_radio_cannot_be_both_the_upstream_station_and_the_ap():
    same_radio = _composite(bus_path="usb-1-3:1.0", permanent_mac="02:00:00:00:00:05",
                            usb_vid_pid="0bda:8179", driver="r8188eu", wireless_phy="phy-synthetic")
    with pytest.raises(CommissioningRefused, match="different radios"):
        GatewayDraft(wan=same_radio, protected_wired=None, protected_ap=AP)


def test_a_draft_with_the_signed_absence_reads_back_identically():
    record = _record(GatewayDraft(wan=WIFI_WAN, protected_wired=None, protected_ap=AP))
    payload = draft_bytes(record)
    decoded = _decode_draft(payload)
    assert decoded.gateway_topology == record.gateway_topology
    assert decoded.digest() == record.digest()


def _rewrite(payload, change):
    document = json.loads(payload)
    change(document["record"]["gateway_topology"])
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


@pytest.mark.parametrize("change", [
    lambda topology: topology.pop(OPTIONAL_GATEWAY_ROLE),
    lambda topology: topology.update(wan=None),
    lambda topology: topology.update(protected_ap=None),
    lambda topology: topology.update(protected_wired=[]),
    lambda topology: topology.update(protected_wired="none"),
])
def test_a_draft_silent_or_wrong_about_the_wired_path_is_refused(change):
    record = _record(GatewayDraft(wan=WIFI_WAN, protected_wired=None, protected_ap=AP))
    with pytest.raises(DraftRefused):
        _decode_draft(_rewrite(draft_bytes(record), change))


def test_a_three_path_draft_missing_its_wired_path_is_refused():
    record = _record(GatewayDraft(wan=WAN, protected_wired=WIRED, protected_ap=AP))
    with pytest.raises(DraftRefused):
        _decode_draft(_rewrite(draft_bytes(record), lambda t: t.pop(OPTIONAL_GATEWAY_ROLE)))


def _gateway_ticket(tmp_path, monkeypatch, *, wired):
    from azazel_nexus_runtime import observation_ticket as handoff

    path = tmp_path / handoff.GATEWAY_TICKET_PATH
    path.parent.mkdir(parents=True)
    topology = SimpleNamespace(bridge="br0", wan="private-wan",
                               protected_wired="private-wired" if wired else None,
                               protected_ap="private-ap")
    monkeypatch.setattr(handoff, "inspect_grant_marker", lambda unit, _root: MarkerIdentity(1, 2, 3))
    monkeypatch.setattr(handoff, "read_current_boot_id", lambda: "boot")
    monkeypatch.setattr(handoff, "restore_commissioning_inputs", lambda _payload: {
        "inventory": SimpleNamespace(interfaces=[]), "gateway_topology": topology,
    })
    monkeypatch.setattr(handoff, "identify_interface", lambda _interfaces, selector: selector)
    monkeypatch.setattr(handoff, "composite", lambda identity: (identity,))
    monkeypatch.setattr(watch, "_max_identity_fields", lambda: 1)
    handoff.write_observation_ticket(SimpleNamespace(payload=b"{}", gateway_topology=topology),
                                     tmp_path, gateway=True)
    monkeypatch.setattr(watch, "GATEWAY_CREDENTIAL", path)
    return path, topology, handoff


def test_the_ticket_carries_the_signed_absence_and_the_watcher_reads_two_paths(tmp_path, monkeypatch):
    path, topology, handoff = _gateway_ticket(tmp_path, monkeypatch, wired=False)
    document = json.loads(path.read_bytes())
    assert document["bindings"]["protected_wired"] is None
    ticket = watch.read_ticket("boot", gateway=True)
    assert ticket.wired_signed is False
    assert [binding.selector for binding in ticket.bindings] == [
        handoff.identity_tag(ticket.key, (role,), (0,)) for role in (topology.wan, topology.protected_ap)
    ]


def test_a_three_path_ticket_still_reads_three_bindings(tmp_path, monkeypatch):
    _gateway_ticket(tmp_path, monkeypatch, wired=True)
    ticket = watch.read_ticket("boot", gateway=True)
    assert ticket.wired_signed is True and len(ticket.bindings) == 3


@pytest.mark.parametrize("role", ["wan", "protected_ap"])
def test_the_watcher_refuses_a_null_for_any_other_role(tmp_path, monkeypatch, role):
    path, _, _ = _gateway_ticket(tmp_path, monkeypatch, wired=True)
    document = json.loads(path.read_bytes())
    document["bindings"][role] = None
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="gateway observation bindings refused"):
        watch.read_ticket("boot", gateway=True)


def test_the_watcher_refuses_a_ticket_silent_about_the_wired_role(tmp_path, monkeypatch):
    path, _, _ = _gateway_ticket(tmp_path, monkeypatch, wired=False)
    document = json.loads(path.read_bytes())
    del document["bindings"]["protected_wired"]
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="gateway observation bindings refused"):
        watch.read_ticket("boot", gateway=True)


def test_the_resolved_links_of_a_two_path_gateway_select_no_wired_index(monkeypatch):
    ticket = watch.Ticket(b"key", ("wan", "ap"), MarkerIdentity(1, 2, 3), wired_signed=False)
    snapshot = {"wan0": (2, True), "ap0": (3, True), "br0": (4, None)}
    monkeypatch.setattr(watch, "_resolved_links", lambda _t: ([("wan0", 2), ("ap0", 3)], snapshot))
    seen = []

    def topology(wan, wired, ap, links):
        seen.append((wan, wired, ap))
        return 4

    import azazel_nexus_runtime.gateway_topology as gateway_topology
    monkeypatch.setattr(gateway_topology, "read_gateway_topology", topology)
    links = watch.resolve_gateway(ticket)
    assert seen == [("wan0", None, "ap0")]
    assert links == watch.GatewayLinks(2, None, 3, 4)
    assert links.selected() == frozenset({2, 3, 4})


def test_a_port_joining_br0_withdraws_a_two_path_gateway(monkeypatch):
    """An unsigned wired port enslaved to br0 is a changed bridge (ADR-0018)."""
    import struct

    from azazel_nexus_runtime.netlink import _HEADER, _IFINFO

    gateway = watch.GatewayLinks(wan=2, wired=None, ap=3, bridge=4)
    attribute = struct.pack("HHI", 8, watch._IFLA_MASTER, gateway.bridge)
    payload = _IFINFO.pack(0, 0, 0, 9, 1 | watch._IFF_LOWER_UP, 0) + attribute
    message = _HEADER.pack(_HEADER.size + len(payload), watch._RTM_NEWLINK, 0, 0, 0) + payload

    class Connection:
        def recvmsg(self, _size):
            return message, None, 0, (0, 0)

    monkeypatch.setattr(watch.select, "select", lambda r, *_: (r, [], []))
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        watch.check_events(Connection(), gateway.selected(), 0, gateway=gateway)
