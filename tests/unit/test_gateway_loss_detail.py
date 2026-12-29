from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from azazel_nexus_runtime import observation_watch as w
from azazel_nexus_runtime.netlink import _HEADER, _IFINFO


LINKS = w.GatewayLinks(1, None, 2, 3)


def message(kind, index, flags):
    data = _IFINFO.pack(0, 0, 0, index, flags, 0)
    return _HEADER.pack(_HEADER.size + len(data), kind, 0, 0, 0) + data


@pytest.mark.parametrize("kind,index,flags,detail", [
    (w._RTM_NEWLINK, 1, w._IFF_UP, "wan_carrier_lost"),
    (w._RTM_NEWLINK, 1, 0, "link_flags"),
    (w._RTM_DELLINK, 1, 0, "link_removed"),
    (w._RTM_NEWLINK, 2, w._IFF_UP, "topology_change"),
    (4, 1, 0, "event_gap"),
])
def test_first_failure_survives_recovery(monkeypatch, kind, index, flags, detail):
    data = message(kind, index, flags)
    data += message(w._RTM_NEWLINK, 1, w._IFF_UP | w._IFF_LOWER_UP)
    conn = Mock()
    conn.recvmsg.return_value = data, [], 0, (0, 0)
    monkeypatch.setattr(w.select, "select", lambda *_: ([conn], [], []))
    with pytest.raises(w.WatchRefused) as error:
        w.check_events(conn, LINKS.selected(), 0, gateway=LINKS)
    assert error.value.detail == detail
    assert error.value.reason == ("observation_watch_unavailable" if kind == 4
                                  else "observation_identity_changed")


@pytest.mark.parametrize("ready", [False, True])
def test_withdrawal_is_terminal(monkeypatch, ready, capsys):
    # Keep the simulated Linux transport local to the watcher on non-Linux hosts.
    monkeypatch.setattr(w, "socket", SimpleNamespace(socket=MagicMock(), AF_NETLINK=16,
                                                    SOCK_RAW=3, NETLINK_ROUTE=0))
    monkeypatch.setattr(w, "read_current_boot_id", lambda: "synthetic")
    monkeypatch.setattr(w, "settle_gateway", lambda *_: LINKS)
    monkeypatch.setattr(w, "inspect_grant_marker", lambda *_: 1)
    monkeypatch.setattr(w, "resolve_gateway", lambda *_: LINKS)
    for name in ("_publish", "_renew", "_publish_gateway_source", "notify_ready",
                 "notify_watchdog"):
        monkeypatch.setattr(w, name, Mock())
    loss = w.WatchRefused("observation_identity_changed", detail="wan_carrier_lost")
    events = Mock(side_effect=([None, None] if ready else []) + [loss])
    monkeypatch.setattr(w, "check_events", events)

    def observe(boot, *, path, gateway):
        w._observe(SimpleNamespace(marker=1), boot, 0, path, 0, gateway=gateway)

    monkeypatch.setattr(w, "_watch", observe)
    assert w.gateway_main([]) == 1
    assert w.notify_ready.call_count == w._renew.call_count == int(ready)
    w._publish.assert_called_once_with(w.GATEWAY_STATUS, "synthetic",
                                       "commissioning_required",
                                       "observation_identity_changed", gateway=True)
    line = capsys.readouterr().err
    assert ("phase=after_ready" if ready else "phase=before_ready") in line
    assert "detail=wan_carrier_lost" in line
    assert "synthetic" not in line
