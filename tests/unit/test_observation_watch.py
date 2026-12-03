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
    ticket = watch.Ticket(b"key", ("original",), MarkerIdentity(1, 2, 3))
    addresses = SimpleNamespace(
        snapshot={"one": (4, None), "two": (5, None)}, unchanged=lambda: True)
    monkeypatch.setattr(watch, "_PermanentAddresses", lambda: addresses)
    monkeypatch.setattr(watch, "read_interfaces", lambda **_kwargs: ())
    monkeypatch.setattr(watch, "project_inventory", lambda _entries: SimpleNamespace(
        available=True,
        identities=[SimpleNamespace(kernel_name_observed="one"),
                    SimpleNamespace(kernel_name_observed="two")]))
    monkeypatch.setattr(watch, "identity_tag", lambda _key, _identity: "original")
    with pytest.raises(watch.WatchRefused, match="observation_identity_changed"):
        watch.resolve_indexes(ticket)


def test_same_boot_restart_leaves_the_withdrawal_snapshot(monkeypatch, tmp_path: Path):
    status = tmp_path / "status.json"
    boot_id = "boot"
    monkeypatch.setattr(watch, "STATUS", status)
    monkeypatch.setattr(watch, "read_boot_id", lambda: boot_id)

    def refuse(_boot):
        raise watch.WatchRefused("observation_not_commissioned")

    monkeypatch.setattr(watch, "read_ticket", refuse)
    assert watch.main([]) == 1
    initial = status.read_bytes()
    assert b"commissioning_required" in initial
    assert watch.main([]) == 1
    assert status.read_bytes() == initial
