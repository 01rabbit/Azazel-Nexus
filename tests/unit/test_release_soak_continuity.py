"""Synthetic only. Endpoints cannot vouch for the intervening time."""
import pytest
from test_release_soak import C, run
from test_release_soak_review import fixture, monitoring, G
from tools.release_soak_review import review


def test_claim_alone_is_not_success():
    assert run(fixture()[0]) == 1


def test_endpoints_alone_are_insufficient():
    r, e = fixture()
    assert review(r, C, G, e) == 'hold'


@pytest.mark.parametrize('i', [1, 2])
@pytest.mark.parametrize('age', [400, 401])
def test_next_boot_must_follow_previous_end(i, age):
    r, e = fixture()
    for phase in ('begin', 'end'):
        e[i][phase]['boot_seconds'] += age - 30
    with pytest.raises(ValueError):
        review(r, C, G, e)


@pytest.mark.parametrize('fault', ['expiry', 'audit', 'grant', 'stop', 'alias', 'clock'])
def test_inconsistent_endpoints(fault):
    r, e = fixture()
    row = r['intervals'][1]
    if fault == 'expiry':
        for phase in ('begin', 'end'):
            e[1][phase]['valid_until'] = row['end']
    elif fault == 'audit':
        e[1]['begin']['tail'] = 'f'*64
    elif fault == 'grant':
        e[1]['end']['grants'] = 'b'*64
    elif fault == 'stop':
        row['no_unplanned_stop'] = False
    elif fault == 'alias':
        row['boot'] = e[1]['begin']['boot'] = e[1]['end']['boot'] = 0
    else:
        row['end'] += 1
        e[1]['end']['utc'] += 1
    with pytest.raises(ValueError):
        review(r, C, G, e)


@pytest.mark.parametrize('field,bad', [
    ('continuous', False), ('continuous', 1), ('start', 58001), ('end', 115599),
    ('audit_tail', 'f'*64), ('valid_until', 250001), ('boot', True)])
def test_monitor_window(field, bad):
    r, e = fixture()
    m = monitoring(r, e)
    m['windows'][1][field] = bad
    with pytest.raises(ValueError):
        review(r, C, G, e, monitor=m)


@pytest.mark.parametrize('field,bad', [
    ('planned', False), ('step', 1), ('from_boot', 0), ('to_boot', 3),
    ('boot_utc', 116000), ('plan', 'e'*64)])
def test_restart_binding(field, bad):
    r, e = fixture()
    m = monitoring(r, e)
    m['reboots'][1][field] = bad
    with pytest.raises(ValueError):
        review(r, C, G, e, monitor=m)


@pytest.mark.parametrize('field,bad', [
    ('commit', 'c'*40), ('grants', 'b'*64), ('console_receipt', 'e'*64),
    ('windows', []), ('reboots', []), ('incidents', ['withdrawal'])])
def test_unmatched_export(field, bad):
    r, e = fixture()
    m = monitoring(r, e)
    m[field] = bad
    with pytest.raises(ValueError):
        review(r, C, G, e, monitor=m)


def test_missing_receipt_does_not_mask_stop():
    r, e = fixture()
    m = monitoring(r, e)
    m['console_receipt'] = None
    assert review(r, C, G, e, monitor=m) == 'hold'
    m['incidents'].append('unplanned stop')
    with pytest.raises(ValueError):
        review(r, C, G, e, monitor=m)


def test_extra_reboot():
    r, e = fixture()
    m = monitoring(r, e)
    m['reboots'].append(m['reboots'][-1])
    with pytest.raises(ValueError):
        review(r, C, G, e, monitor=m)


@pytest.mark.parametrize('size', [1, 2, 3])
def test_partial_no_credit_for_renewal(size):
    r, e = fixture()
    r['renewal'] = False
    r['intervals'] = r['intervals'][:size]
    e = e[:size]
    assert review(r, C, G, e, monitor=monitoring(r,e)) == 'pending'


def test_quiet_audit_needs_monitor_too():
    r, e = fixture()
    for i, (row, item) in enumerate(zip(r['intervals'], e)):
        row['audit_start'] = row['audit_end'] = 0
        for phase in ('begin', 'end'):
            item[phase].update(seq=0, tail='1'*64)
        if i:
            item['prior'] = [0, '1'*64]
    assert review(r, C, G, e) == 'hold'
    assert review(r, C, G, e, monitor=monitoring(r,e)) == 'duration_only'
