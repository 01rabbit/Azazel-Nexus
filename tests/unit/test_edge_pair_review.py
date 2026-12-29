"""Synthetic only; do not execute nft or read machine state."""
from dataclasses import replace
import pytest
from test_os_boot_guard import fixture, BOOT
from tools.edge_pair_review import compare, Table, PRIMARY, SECONDARY, Unsafe

NOW = 1_000_000_000
SHAPES = (b'primary-layout', b'mirror-layout')


def sample():
    evidence, ledger, live = fixture()
    flow = evidence.approvals[0].flow
    pair = tuple(Table(n, s, ((flow, NOW + 500_000_000),))
                 for n, s in zip((PRIMARY, SECONDARY), SHAPES))
    return dict(evidence=evidence, ledger=ledger, live=live, boot=BOOT, now=NOW,
                wall=100., epoch='a'*32, last_serial=0, wan=('wan0',), shapes=SHAPES, tables=pair)


def test_match():
    assert compare(**sample()) == 'SYNTHETIC_MATCH_ONLY'


@pytest.mark.parametrize('field,value', [('source','192.0.2.3'),('original','192.0.2.4'),
    ('local','192.0.2.5'),('port',8080),('port',22),('port',12222),('ingress','br0'),
    ('source','2001:db8::1')])
def test_symmetric_change(field,value):
    args = sample()
    flow, end = args['tables'][0].members[0]
    altered = replace(flow, **{field:value})
    args['tables'] = tuple(replace(t,members=((altered,end),)) for t in args['tables'])
    with pytest.raises(Unsafe, match='membership|scope|address'):
        compare(**args)


@pytest.mark.parametrize('case', ['missing','duplicate','shape','empty','expired','overlong',
    'unequal','edge_missing','rule_missing','revoked','replay','epoch','stale','topology',
    'listener','observation','short_deadline','duplicate_approval','wrong_boot'])
def test_refuses(case):
    a = sample()
    p, m = a['tables']
    e = a['evidence']
    f, end = p.members[0]
    if case == 'missing': a['tables'] = (p,)
    elif case == 'duplicate': a['tables'] = (p,p)
    elif case == 'shape': a['tables'] = tuple(replace(t,shape=b'drift') for t in (p,m))
    elif case == 'empty': a['tables'] = tuple(replace(t,members=()) for t in (p,m))
    elif case in ('expired','overlong'):
        a['tables'] = tuple(replace(t,members=((f,NOW if case=='expired' else end+1),)) for t in (p,m))
    elif case == 'unequal': a['tables'] = (p,replace(m,members=((f,end-1),)))
    elif case == 'edge_missing': a['ledger']['tasks'].clear()
    elif case == 'rule_missing': a['live']['nftables'].pop()
    elif case == 'revoked': a['evidence'] = replace(e,approvals=())
    elif case == 'replay': a['last_serial'] = 1
    elif case == 'epoch': a['epoch'] = 'b'*32
    elif case == 'stale': a['evidence'] = replace(e,observed_ns=NOW-250_000_001)
    elif case in ('topology','listener','observation'): a['evidence'] = replace(e,**{case+'_ok':False})
    elif case == 'short_deadline': a['ledger']['tasks'][0]['due_boottime_ns'] = end-1
    elif case == 'duplicate_approval': a['evidence'] = replace(e,approvals=e.approvals*2)
    elif case == 'wrong_boot': a['ledger']['tasks'][0]['due_boot_id'] = 'different'
    else: pytest.fail('unknown case')
    with pytest.raises(Unsafe): compare(**a)
