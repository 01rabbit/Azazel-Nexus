"""Independent synthetic anchors, not derived by reading the observed points."""
from hashlib import sha256
import json
import pytest
from azazel_r3_backup_review import Blocked
from f9_review import review as classify, OLD, NEW, RANKS, POINTS, LEGACY, WEB


def test_executor_step_order():
    import ast
    from pathlib import Path
    from f9_review import STEPS
    module = ast.parse(Path(__file__).with_name('slot_transition.py').read_text())
    assert [ast.literal_eval(n.value) for n in module.body if isinstance(n, ast.Assign)
            and getattr(n.targets[0], 'id', None) == 'STEPS'] == [STEPS]


def evidence():
    old, new, floor = (sha256(b).hexdigest() for b in (b'old inventory', b'new inventory', b'floor'))
    records = []
    for name in ('prepared', 'slot-withdrawn', 'policy-exchanged', 'slot-promoted'):
        document = dict(contract='edge-slot-rehearsal/v1', old=old, new=new, floor=floor,
                        archive_pins=[OLD, NEW], policy_pins=[LEGACY, WEB], step=name)
        records.append((name, json.dumps(document, sort_keys=True, separators=(',', ':')).encode()+b'\n'))
    final = (new, None, old, WEB, LEGACY)
    return dict(references=(old, new, floor), journal=tuple(records),
                views=((old, new, None, LEGACY, WEB), final, final),
                repair=(('isolated', '2'), ('revalidated', new), ('reapplied-R-only', new),
                        ('rebooted', '3'), ('verified', sha256(history(3)).digest())))


def review(p, w):
    return classify(p, w, **evidence())


@pytest.mark.parametrize('field,size', [('journal', 4), ('repair', 5)])
def test_cut_and_resume(field, size):
    p, w = fixtures()
    e = evidence()
    full = e[field]
    assert len(full) == size
    for cut in range(size):
        e[field] = full[:cut]
        with pytest.raises(Blocked, match='journal|repair'):
            classify(p, w, **e)
        e[field] += full[cut:]
        assert classify(p, w, **e) == 'SYNTHETIC_FORWARD_ONLY_R3_HOLD'
        e[field] = full[:cut] + (('restore-S', 'forbidden'),) + full[cut+1:]
        with pytest.raises(Blocked, match='journal|repair'):
            classify(p, w, **e)


@pytest.mark.parametrize('i', range(3))
@pytest.mark.parametrize('j', range(5))
def test_mixed_or_incomplete_inventory(i, j):
    e = evidence()
    views = list(e['views'])
    views[i] = views[i][:j] + ('unknown',) + views[i][j+1:]
    e['views'] = tuple(views)
    with pytest.raises(Blocked, match='slot inventory'):
        classify(*fixtures(), **e)


def test_replayed_history_with_matching_witness():
    p, w = fixtures()
    p[2]['audit'] = history(2)
    w = w[:2] + (w[2][:2] + w[1][2:6] + w[2][6:],)
    with pytest.raises(Blocked, match='no new boot audit'):
        review(p, w)


def history(n):
    return b''.join((json.dumps(dict(sequence=i, event='fixture', event_hash=str(i),
                                  previous_hash=str(i-1))) + '\n').encode()
                    for i in range(1, n+1))


def fixtures():
    points = tuple(dict(point=name, boot=str(i), audit=history(i), verified=True,
                        ranks=dict.fromkeys(RANKS, i), floor=('0.2.3', OLD) if i == 1
                        else ('0.2.4', NEW), rev_seq=i, revoked=frozenset(),
                        restored_s=False, isolated=True, activation=True)
                   for i, name in enumerate(POINTS, 1))
    witnesses = tuple((label, str(i), i, i, str(i), sha256(history(i)).digest(), i, frozenset())
                      for i, label in enumerate(POINTS, 1))
    return points, witnesses


def test_forward_only_with_old_revoked():
    p, w = fixtures()
    p[-1]['revoked'] = frozenset({OLD})
    w = w[:2] + (w[-1][:-1] + (frozenset({OLD}),),)
    assert review(p, w) == 'SYNTHETIC_FORWARD_ONLY_R3_HOLD'


@pytest.mark.parametrize('index', range(3))
@pytest.mark.parametrize('field,value', [('restored_s', True), ('verified', 1), ('isolated', None),
    ('activation', False), ('rev_seq', True), ('revoked', frozenset({OLD, NEW})),
    ('floor', ('0.2.4', OLD)), ('audit', b'incomplete'), ('boot', '')])
def test_bad_evidence(index, field, value):
    p, w = fixtures()
    p[index][field] = value
    with pytest.raises(Blocked):
        review(p, w)


@pytest.mark.parametrize('index', range(3))
def test_missing_witness_or_state(index):
    p, w = fixtures()
    with pytest.raises(Blocked):
        review(p, w[:index] + w[index+1:])
    with pytest.raises(Blocked):
        review(p[:index] + p[index+1:], w)
    del p[index]['restored_s']
    with pytest.raises(Blocked):
        review(p, w)


@pytest.mark.parametrize('index', (1, 2))
@pytest.mark.parametrize('rank', RANKS)
def test_lower_rank(index, rank):
    p, w = fixtures()
    p[index]['ranks'][rank] = 0
    with pytest.raises(Blocked, match='rank regression'):
        review(p, w)


@pytest.mark.parametrize('seq,previous,current', [(1, (), ()), (2, (), (OLD,)), (3, (OLD,), ())])
def test_revocation_rollback_or_fork(seq, previous, current):
    p, w = fixtures()
    p[1]['revoked'] = frozenset(previous)
    w = (w[0], w[1][:-1] + (frozenset(previous),), w[2])
    p[2].update(rev_seq=seq, revoked=frozenset(current))
    with pytest.raises(Blocked, match='revocation drift'):
        review(p, w)


def test_old_build_not_recovery():
    p, w = fixtures()
    p[2]['floor'] = p[0]['floor']
    with pytest.raises(Blocked, match='floor'):
        review(p, w)


def test_truncated_consistent_local_history():
    p, w = fixtures()
    p[2]['audit'] = history(2)
    with pytest.raises(Blocked, match='independent witness'):
        review(p, w)


def test_prefix_rewritten_even_with_new_final_witness():
    p, w = fixtures()
    raw = p[2]['audit'].replace(b'fixture', b'changed', 1)
    p[2]['audit'] = raw
    w = w[:2] + (w[2][:5] + (sha256(raw).digest(),) + w[2][6:],)
    with pytest.raises(Blocked, match='audit prefix'):
        review(p, w)
