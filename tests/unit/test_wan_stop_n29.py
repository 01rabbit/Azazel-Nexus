"""#652: synthetic watcher lifecycle, no kernel events or live status paths."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, MagicMock

import pytest
from azazel_nexus_runtime import observation_watch as w
from test_gateway_loss_detail import message


@pytest.mark.parametrize('wired', [None, 4])
@pytest.mark.parametrize('stage', ['before_source', 'before_ready', 'after_ready', 'after_renewal'])
@pytest.mark.parametrize('fault', ['carrier', 'gap'])
def test_latched_stop(tmp_path, monkeypatch, capsys, wired, stage, fault):
    links = w.GatewayLinks(1, wired, 2, 3)
    ticket = SimpleNamespace(marker=(1, 2), wired_signed=wired is not None)
    status = tmp_path / 'status.json'
    source = Mock()
    docs = []
    def replace(path, data, mode):
        assert path == status
        docs.append(json.loads(data))
    def patch(name, value):
        monkeypatch.setattr(w, name, value)
    patch('GATEWAY_STATUS', status)
    patch('GATEWAY_SOURCE', source)
    patch('_replace', replace)
    patch('os', Mock(wraps=w.os, fchmod=Mock(), **{k:getattr(w.os,k) for k in
          ('O_CREAT','O_EXCL','O_WRONLY','O_NOFOLLOW','O_CLOEXEC')}))
    patch('process_start_ticks', lambda _: 12)
    patch('read_current_boot_id', lambda: 'synthetic')
    patch('read_boottime_ns', lambda: 100)
    patch('read_ticket', Mock(return_value=ticket))
    patch('inspect_grant_marker', lambda _: ticket.marker)
    for name in ('notify_ready', 'notify_watchdog', '_publish_gateway_source'):
        patch(name, Mock())
    for name in ('settle_gateway', 'resolve_gateway'):
        patch(name, Mock(return_value=links))
    sock = MagicMock()
    patch('socket', SimpleNamespace(socket=sock, AF_NETLINK=16, SOCK_RAW=3,
                                    NETLINK_ROUTE=0, MSG_TRUNC=32))
    conn = sock.return_value.__enter__.return_value
    down = message(w._RTM_NEWLINK, 1, w._IFF_UP)
    up = message(w._RTM_NEWLINK, 1, w._IFF_UP | w._IFF_LOWER_UP)
    conn.recvmsg.return_value = (down + up, [], 32 if fault == 'gap' else 0, (0, 0))
    quiet, renewals = {'before_source':(0,0), 'before_ready':(1,0),
                       'after_ready':(2,1), 'after_renewal':(4,2)}[stage]
    patch('select', SimpleNamespace(select=Mock(side_effect=[([],[],[])]*quiet + [([conn],[],[])])))
    assert w.gateway_main([]) == 1
    err = capsys.readouterr().err
    assert ('phase=after_ready' if renewals else 'phase=before_ready') in err
    assert ('detail=event_gap' if fault == 'gap' else 'detail=wan_carrier_lost') in err
    terminal = 'unavailable' if fault == 'gap' else 'commissioning_required'
    assert [d['state'] for d in docs] == ['ready']*renewals + [terminal]
    assert docs[-1]['acquisition_epoch'] is None and docs[-1]['grant_marker'] is None
    assert w.notify_ready.call_count == int(bool(renewals))
    assert w.notify_watchdog.call_count == renewals
    assert w._publish_gateway_source.call_count == int(stage != 'before_source')
    source.unlink.assert_called_once_with(missing_ok=True)
    assert (tmp_path / 'started').is_file()
    assert w.gateway_main([]) == 1
    assert 'refused a same-boot restart' in capsys.readouterr().err
    assert len(docs) == renewals + 1
    sock.assert_called_once()
    w.read_ticket.assert_called_once()


def test_packaged_dependency_edges():
    root = Path(__file__).resolve().parents[2] / 'packaging/systemd'
    watch = 'azazel-gateway-observation-watch.service'
    source = 'azazel-edge-gateway-source.service'
    gateway = 'azazel-edge-gateway.service'
    for unit, deps in [(watch, []), (source, [watch]), (gateway, [watch, source])]:
        lines = (root / unit).read_text().splitlines()
        assert not any(line.startswith('Restart=') and line != 'Restart=no' for line in lines)
        for dep in deps:
            assert {'After='+dep, 'BindsTo='+dep} <= set(lines)
