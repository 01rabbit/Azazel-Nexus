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
