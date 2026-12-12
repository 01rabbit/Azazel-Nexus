from pathlib import Path
from types import SimpleNamespace

import pytest

from azazel_nexus_runtime import observation_watch as watch
from azazel_nexus_runtime.activation_markers import MarkerIdentity
from azazel_nexus_runtime.netlink import _HEADER, _IFINFO


def link_message(kind, index):
    payload = _IFINFO.pack(0, 0, 0, index, 0, 0)
    return _HEADER.pack(_HEADER.size + len(payload), kind, 0, 0, 0) + payload


def test_queued_remove_and_reinsert_never_renews_positive(monkeypatch):
    data = link_message(17, 4) + link_message(16, 4)
    connection = SimpleNamespace(recvmsg=lambda _size: (data, [], 0, (0, 1)))
    monkeypatch.setattr(watch.select, "select", lambda *_args: ([connection], [], []))
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        watch.check_events(connection, frozenset({4}), 0)


def test_link_monitor_overrun_is_a_terminal_refusal(monkeypatch):
    data = _HEADER.pack(_HEADER.size, 4, 0, 0, 0)
    connection = SimpleNamespace(recvmsg=lambda _size: (data, [], 0, (0, 1)))
    monkeypatch.setattr(watch.select, "select", lambda *_args: ([connection], [], []))
    with pytest.raises(watch.WatchRefused, match="observation_watch_unavailable"):
        watch.check_events(connection, frozenset({4}), 0)


def test_ambiguous_composite_withholds_even_with_the_original_present(monkeypatch):
    original = ("selected", None)
    competing = ("selected", "newly available")
    binding = watch.Binding((0,), watch.identity_tag(b"key", original, (0,)),
                            watch.identity_tag(b"key", original))
    ticket = watch.Ticket(b"key", (binding,), MarkerIdentity(1, 2, 3))
    addresses = SimpleNamespace(
        snapshot={"one": (4, None), "two": (5, None)}, unchanged=lambda: True)
    monkeypatch.setattr(watch, "_PermanentAddresses", lambda: addresses)
    monkeypatch.setattr(watch, "read_interfaces", lambda **_kwargs: ())
    monkeypatch.setattr(watch, "project_inventory", lambda _entries: SimpleNamespace(
        available=True,
        identities=[SimpleNamespace(kernel_name_observed="one", fields=original),
                    SimpleNamespace(kernel_name_observed="two", fields=competing)]))
    monkeypatch.setattr(watch, "composite", lambda identity: identity.fields)
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        watch.resolve_indexes(ticket)


def test_same_boot_restart_leaves_the_withdrawal_snapshot(monkeypatch, tmp_path: Path):
    status = tmp_path / "status.json"
    boot_id = "boot"
    monkeypatch.setattr(watch, "STATUS", status)
    monkeypatch.setattr(watch, "read_current_boot_id", lambda: boot_id)

    def refuse(_boot):
        raise watch.WatchRefused("observation_not_commissioned")

    monkeypatch.setattr(watch, "read_ticket", refuse)
    assert watch.main([]) == 1
    initial = status.read_bytes()
    assert b"commissioning_required" in initial
    assert watch.main([]) == 1
    assert status.read_bytes() == initial


def test_ticket_covers_only_signed_observation_roles(tmp_path, monkeypatch):
    from azazel_nexus_runtime import observation_ticket as handoff

    path = tmp_path / handoff.TICKET_PATH
    path.parent.mkdir(parents=True)
    marker = MarkerIdentity(1, 2, 3)
    assignments = [
        SimpleNamespace(role="management", selector="private-management"),
        SimpleNamespace(role="observation", selector="private-observation"),
    ]
    monkeypatch.setattr(handoff, "inspect_grant_marker", lambda _unit, _root: marker)
    monkeypatch.setattr(handoff, "read_current_boot_id", lambda: "boot")
    monkeypatch.setattr(handoff, "restore_commissioning_inputs", lambda _payload: {
        "topology_profile": SimpleNamespace(commissioned_assignments=assignments),
        "inventory": SimpleNamespace(interfaces=[]),
    })
    matched = []

    def identify(_interfaces, selector):
        matched.append(selector)
        return selector

    monkeypatch.setattr(handoff, "identify_interface", identify)
    monkeypatch.setattr(handoff, "composite", lambda _identity: (1,))
    monkeypatch.setattr(handoff, "identity_tag", lambda _key, _identity, fields=None: "1" * 64)
    handoff.write_observation_ticket(SimpleNamespace(payload=b"{}"), tmp_path)
    assert matched == ["private-observation"]
    assert b"private-" not in path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o600
    monkeypatch.setattr(watch, "CREDENTIAL", path)
    monkeypatch.setattr(watch, "_max_identity_fields", lambda: 1)
    ticket = watch.read_ticket("boot")
    assert ticket.marker == marker
    assert ticket.bindings == (watch.Binding((0,), "1" * 64, "1" * 64),)
    with pytest.raises(ValueError, match="ticket shape refused"):
        watch.read_ticket("another-boot")


def test_delayed_publish_does_not_refresh_an_expired_epoch(monkeypatch, tmp_path):
    ticket = watch.Ticket(b"key", (), MarkerIdentity(1, 2, 3))
    clock = iter((1_500_000_000, 3_100_000_000))
    published = []
    locks = []
    monkeypatch.setattr(watch, "read_boottime_ns", lambda: next(clock))
    monkeypatch.setattr(watch, "_publish", lambda *args, **kw: published.append(kw["observed"]))
    monkeypatch.setattr(watch.fcntl, "lockf", lambda *args: locks.append(args))

    with pytest.raises(watch.WatchRefused, match="observation_watch_unavailable"):
        watch._renew(tmp_path / "status", "boot", ticket, 10, 9, 1_000_000_000)

    assert published == [1_500_000_000]
    assert locks == [(9, watch.fcntl.LOCK_EX | watch.fcntl.LOCK_NB, 1, 1)]


def gateway_event(index, *, master=None, up=True, carrier=True, name=None):
    import struct

    flags = (watch._IFF_UP if up else 0) | (watch._IFF_LOWER_UP if carrier else 0)
    payload = _IFINFO.pack(0, 0, 0, index, flags, 0)
    if master is not None:
        payload += struct.pack("HHI", 8, watch._IFLA_MASTER, master)
    if name is not None:
        value = name.encode("ascii") + b"\0"
        payload += struct.pack("HH", 4 + len(value), watch._IFLA_IFNAME)
        payload += value + bytes(-len(value) % 4)
    return _HEADER.pack(_HEADER.size + len(payload), 16, 0, 0, 0) + payload


@pytest.mark.parametrize("event", (
    gateway_event(4) + gateway_event(4, master=7),
    gateway_event(5, master=7, up=False) + gateway_event(5, master=7),
    gateway_event(6, master=12) + gateway_event(6),
    gateway_event(10, master=7) + gateway_event(10),
    link_message(17, 7) + gateway_event(7),
    gateway_event(7, name="other") + gateway_event(7, name="br0"),
    gateway_event(6, carrier=False) + gateway_event(6),
    gateway_event(4, master=7, carrier=False) + gateway_event(4, master=7),
    gateway_event(7, up=False) + gateway_event(7),
))
def test_gateway_link_events_latch_rapid_topology_drift(monkeypatch, event):
    links = watch.GatewayLinks(wan=6, wired=4, ap=5, bridge=7)
    connection = SimpleNamespace(recvmsg=lambda _size: (event, [], 0, (0, 1)))
    monkeypatch.setattr(watch.select, "select", lambda *_args: ([connection], [], []))
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        watch.check_events(connection, links.selected(), 0, gateway=links)


def test_gateway_healthy_events_allow_roles_and_unrelated_links(monkeypatch):
    links = watch.GatewayLinks(wan=6, wired=4, ap=5, bridge=7)
    data = gateway_event(4, master=7) + gateway_event(5, master=7) + gateway_event(6)
    data += gateway_event(8, master=9)
    connection = SimpleNamespace(recvmsg=lambda _size: (data, [], 0, (0, 1)))
    queue = iter(([connection], []))
    monkeypatch.setattr(watch.select, "select", lambda *_args: (next(queue), [], []))
    watch.check_events(connection, links.selected(), 0, gateway=links)


def test_gateway_source_requires_protected_leaf(tmp_path, monkeypatch):
    import json

    directory = tmp_path / "source"
    directory.mkdir()
    source = directory / "acquisition.json"
    monkeypatch.setattr(watch, "GATEWAY_SOURCE", source)
    with pytest.raises(watch.WatchRefused, match="observation_watch_unavailable"):
        watch._publish_gateway_source(7, "epoch")
    directory.chmod(0o2750)
    watch._publish_gateway_source(7, "epoch")
    assert source.stat().st_mode & 0o777 == 0o640
    assert json.loads(source.read_bytes()) == {
        "schema": "azazel-edge/acquisition/v1",
        "route": "gateway",
        "epoch": "epoch",
        "ifindex": 7,
        "interface": "br0",
    }


def test_gateway_ticket_authenticates_roles_and_separates_passive_format(tmp_path, monkeypatch):
    import json

    from azazel_nexus_runtime import observation_ticket as handoff

    path = tmp_path / handoff.GATEWAY_TICKET_PATH
    path.parent.mkdir(parents=True)
    marker = MarkerIdentity(1, 2, 3)
    topology = SimpleNamespace(bridge="br0", wan="private-wan",
                               protected_wired="private-wired", protected_ap="private-ap")
    active = []
    monkeypatch.setattr(handoff, "inspect_grant_marker",
                        lambda unit, _root: active.append(unit) or marker)
    monkeypatch.setattr(handoff, "read_current_boot_id", lambda: "boot")
    monkeypatch.setattr(handoff, "restore_commissioning_inputs", lambda _payload: {
        "inventory": SimpleNamespace(interfaces=[]), "gateway_topology": topology,
    })
    monkeypatch.setattr(handoff, "identify_interface", lambda _interfaces, selector: selector)
    monkeypatch.setattr(handoff, "composite", lambda identity: (identity,))
    monkeypatch.setattr(watch, "_max_identity_fields", lambda: 1)
    handoff.write_observation_ticket(SimpleNamespace(payload=b"{}", gateway_topology=topology),
                                     tmp_path, gateway=True)
    assert active == [handoff.GATEWAY_UNIT]
    assert not (tmp_path / handoff.TICKET_PATH).exists()
    assert b"private-" not in path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o600

    monkeypatch.setattr(watch, "GATEWAY_CREDENTIAL", path)
    monkeypatch.setattr(watch, "CREDENTIAL", path)
    ticket = watch.read_ticket("boot", gateway=True)
    assert ticket.marker == marker
    assert [binding.selector for binding in ticket.bindings] == [
        handoff.identity_tag(ticket.key, (getattr(topology, role),), (0,))
        for role in handoff.GATEWAY_ROLES
    ]
    with pytest.raises(ValueError, match="ticket shape refused"):
        watch.read_ticket("boot")
    invalid = json.loads(path.read_bytes())
    del invalid["bindings"]["protected_ap"]
    path.write_text(json.dumps(invalid))
    with pytest.raises(ValueError, match="gateway observation bindings refused"):
        watch.read_ticket("boot", gateway=True)


def test_gateway_watch_withdraws_its_capture_handoff_before_returning(tmp_path, monkeypatch):
    path = tmp_path / "status.json"
    source = tmp_path / "acquisition.json"
    monkeypatch.setattr(watch, "GATEWAY_SOURCE", source)
    monkeypatch.setattr(watch, "process_start_ticks", lambda _pid: 10)
    monkeypatch.setattr(watch, "read_ticket", lambda _boot, *, gateway: object())

    def observe(*_args, gateway):
        assert gateway
        source.write_text("ready")
        raise watch.WatchRefused("observation_identity_changed")

    monkeypatch.setattr(watch, "_observe", observe)
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        watch._watch("boot", path=path, gateway=True)
    assert not source.exists()

    # A failed second invocation must never remove another watcher's handoff.
    source.write_text("other owner")
    with pytest.raises(FileExistsError):
        watch._watch("boot", path=path, gateway=True)
    assert source.read_text() == "other owner"


# -- settling before the first READY (late uplink at boot) -------------------

_SIGNED = [("wan", 6), ("wired", 4), ("ap", 5)]
_SETTLED = watch.GatewayLinks(wan=6, wired=4, ap=5, bridge=7)


def _settle(monkeypatch, topology, *, links=None, events=None):
    """Drive settle_gateway one poll per step of 0.5 s of boottime.

    ``topology`` yields per poll either GatewayLinks or None (not yet up).
    """
    polls = iter(topology)
    resolved = iter(links) if links is not None else None
    now = [0]

    def resolved_links(_ticket):
        return (list(next(resolved)) if resolved is not None else list(_SIGNED)), {}

    def gateway_links(_ticket, _links, _snapshot):
        current = next(polls)
        if current is None:
            raise watch.WatchRefused("observation_identity_changed")
        return current

    def check(_connection, selected, timeout, **_kwargs):
        assert selected == frozenset({4, 5, 6}) and timeout == watch.INTERVAL
        if events is not None:
            events(now[0])
        now[0] += 500_000_000

    monkeypatch.setattr(watch, "_resolved_links", resolved_links)
    monkeypatch.setattr(watch, "_gateway_links", gateway_links)
    monkeypatch.setattr(watch, "check_events", check)
    return watch.settle_gateway(object(), object(), clock=lambda: now[0]), now[0]


def test_a_late_uplink_settles_without_withdrawal(monkeypatch):
    # Upstream not associated for 3 s, then steady.
    steps = [None] * 6 + [_SETTLED] * 40
    links, elapsed = _settle(monkeypatch, steps)
    assert links == _SETTLED
    assert elapsed == 3_000_000_000 + watch.SETTLE_NS


def test_a_transient_drop_and_return_to_the_signed_path_restarts_the_count(monkeypatch):
    # Up for 2 s, one failed lease drops the station, back on the same path.
    steps = [_SETTLED] * 4 + [None] * 3 + [_SETTLED] * 40
    links, elapsed = _settle(monkeypatch, steps)
    assert links == _SETTLED
    assert elapsed == 3_500_000_000 + watch.SETTLE_NS


def test_a_different_link_instance_before_ready_still_refuses_at_once(monkeypatch):
    moved = [("wan", 9), ("wired", 4), ("ap", 5)]
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        _settle(monkeypatch, [None] * 10, links=[_SIGNED, _SIGNED, moved])


def test_an_identity_mismatch_before_ready_still_refuses_at_once(monkeypatch):
    calls = []

    def resolved_links(_ticket):
        calls.append(1)
        if len(calls) > 2:
            raise watch.WatchRefused("observation_identity_changed")
        return list(_SIGNED), {}

    monkeypatch.setattr(watch, "_resolved_links", resolved_links)
    monkeypatch.setattr(watch, "_gateway_links", lambda *_args: _SETTLED)
    monkeypatch.setattr(watch, "check_events", lambda *_args, **_kw: None)
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        watch.settle_gateway(object(), object(), clock=lambda: 0)


def test_a_deleted_signed_link_before_ready_still_refuses(monkeypatch):
    def events(at):
        if at >= 1_000_000_000:
            raise watch.WatchRefused("observation_identity_changed")

    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        _settle(monkeypatch, [None] * 10, events=events)


def test_a_path_that_never_settles_refuses_at_the_deadline(monkeypatch):
    flapping = [_SETTLED, None] * 100
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        _settle(monkeypatch, flapping)
    assert watch.SETTLE_DEADLINE_NS + watch.SETTLE_NS < 30_000_000_000


def test_after_ready_a_wan_carrier_drop_still_withdraws(monkeypatch):
    # The settle window does not reach past READY (ADR-0017, ADR-0018).
    event = gateway_event(6, carrier=False) + gateway_event(6)
    connection = SimpleNamespace(recvmsg=lambda _size: (event, [], 0, (0, 1)))
    monkeypatch.setattr(watch.select, "select", lambda *_args: ([connection], [], []))
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        watch.check_events(connection, _SETTLED.selected(), 0, gateway=_SETTLED)


def test_a_same_boot_restart_after_a_real_withdrawal_is_still_refused(monkeypatch, tmp_path):
    status = tmp_path / "status.json"
    (tmp_path / "started").write_text("1 1\n")
    monkeypatch.setattr(watch, "GATEWAY_STATUS", status)
    monkeypatch.setattr(watch, "read_current_boot_id", lambda: "a" * 32)
    monkeypatch.setattr(watch, "read_ticket", lambda *_a, **_k: pytest.fail("ticket read"))
    assert watch.gateway_main([]) == 1
    assert not status.exists()
