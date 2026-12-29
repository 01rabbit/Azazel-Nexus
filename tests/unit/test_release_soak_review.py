import pytest
from tools.release_soak_review import review, snapshot
from tools.release_soak import CHECKS
from test_release_soak import C, evidence

G = 'a'*64

def fixture():
    record = evidence()
    def point(i):
        row = record['intervals'][i//2]
        edge = 'end' if i%2 else 'start'
        seq = row['audit_'+edge]
        return dict(commit=C, boot=i//2, utc=row[edge], boot_seconds=30+57600*(i%2),
                    seq=seq, tail=str(seq+1)*64, grants=G, valid_until=250000,
                    checks=dict.fromkeys(CHECKS, True))
    return record, [dict(begin=point(2*i), end=point(2*i+1),
                         prior=[i,str(i+1)*64] if i else None) for i in range(3)]


def monitoring(r, e):
    plan = 'd'*64
    rows = r['intervals']
    return dict(commit=C, grants=G, incidents=[], console_receipt=plan if r['renewal'] else None,
                windows=[dict(boot=row['boot'], start=row['start'], end=row['end'],
                              continuous=True, valid_until=item['end']['valid_until'],
                              audit_tail=item['end']['tail']) for row,item in zip(rows,e)],
                reboots=[dict(plan=plan, step=i, from_boot=i-1, to_boot=i,
                              planned=True, boot_utc=58000*i-30) for i in range(1,len(rows))])


def test_target():
    r,e=fixture()
    assert review(r,C,G,e,monitor=monitoring(r,e))=='duration_only'
    r['intervals'][2]['runtime']-=1
    r['intervals'][2]['end']-=1
    e[2]['end']['utc']-=1
    e[2]['end']['boot_seconds']-=1
    assert review(r,C,G,e,monitor=monitoring(r,e))=='pending'


@pytest.mark.parametrize('field,value', [('seq',True),('boot',1),('utc',0),('boot_seconds',0),
    ('grants','b'*64),('commit','c'*40),('tail','0'*64),('valid_until',12)])
def test_bad_finish(field,value):
    r,e=fixture(); e[0]['end'][field]=value
    with pytest.raises(ValueError):review(r,C,G,e)


@pytest.mark.parametrize('check', CHECKS)
@pytest.mark.parametrize('phase',['begin','end'])
def test_failed_boundary(check,phase):
    r,e=fixture();e[1][phase]['checks'][check]=False
    with pytest.raises(ValueError):review(r,C,G,e)


@pytest.mark.parametrize('bad',[None,[True,'2'*64],[1,'f'*64],[4,'2'*64]])
def test_wrong_anchor(bad):
    r,e=fixture();e[1]['prior']=bad
    with pytest.raises(ValueError):review(r,C,G,e)


def test_missing_evidence():
    r,e=fixture()
    with pytest.raises(ValueError):review(r,C,G,e[:-1])
    with pytest.raises(ValueError):snapshot(e[0]['begin'],C,'f'*64)
