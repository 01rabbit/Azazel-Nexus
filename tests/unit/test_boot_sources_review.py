"""Synthetic M3 controls. No systemd, network, file writes or device access."""
from copy import deepcopy
import pytest

from tools.boot_sources_review import LEGACY, SCOPES, review

C = 'a' * 64


@pytest.fixture
def pair():
    refs, seen = {}, {}
    for phase in ('normal', 'recovery'):
        sources = {k: {} for k in SCOPES}
        sources['units']['azazel-os-hold.service'] = 'b' * 64
        sources['ruleset_writers']['reviewed-hold'] = 'c' * 64
        sources['dropins']['ssh.service.d/90-azazel-guard.conf'] = 'd' * 64
        refs[phase] = dict(candidate=C, phase=phase, sources=sources)
        seen[phase] = dict(deepcopy(refs[phase]), unaccounted_processes=[],
                           outstanding_leases=[], pending_jobs=[], collection_errors=[],
                           legacy=dict(Id=LEGACY, LoadState='masked', ActiveState='inactive',
                                       MainPID='0', ControlPID='0', NeedDaemonReload='no'))
    return refs, seen


@pytest.mark.parametrize('state', ['masked', 'not-found'])
def test_only_consistency(pair, state):
    pair[1]['normal']['legacy']['LoadState'] = state
    assert review(C, *pair) == 'INVENTORY_MATCH_ONLY'


@pytest.mark.parametrize('phase', ['normal', 'recovery'])
@pytest.mark.parametrize('scope', SCOPES)
def test_extra_or_missing(pair, phase, scope):
    data = pair[1][phase]['sources']
    data[scope]['unexpected'] = 'e' * 64
    with pytest.raises(ValueError, match='source drift'):
        review(C, *pair)
    del data[scope]
    with pytest.raises(ValueError, match='coverage'):
        review(C, *pair)


@pytest.mark.parametrize('key,value', [('LoadState', 'loaded'), ('ActiveState', 'activating'),
                                       ('MainPID', '7'), ('MainPID', False), ('ControlPID', '4'),
                                       ('NeedDaemonReload', 'yes'), ('Id', 'other.service')])
def test_legacy(pair, key, value):
    pair[1]['recovery']['legacy'][key] = value
    with pytest.raises(ValueError, match='legacy state'):
        review(C, *pair)


@pytest.mark.parametrize('key', ['unaccounted_processes', 'pending_jobs',
                                 'outstanding_leases', 'collection_errors'])
def test_conflict(pair, key):
    obs = pair[1]['normal']
    for value in (['unresolved'], None, False):
        obs[key] = value
        with pytest.raises(ValueError, match=key):
            review(C, *pair)
    del obs[key]
    with pytest.raises(ValueError, match='snapshot'):
        review(C, *pair)


def test_scope_binding(pair):
    refs, seen = pair
    with pytest.raises(ValueError, match='binding'):
        review('f' * 64, *pair)
    with pytest.raises(ValueError, match='observations'):
        review(C, refs, {'normal': seen['normal']})
    seen['recovery'] = seen['normal']
    with pytest.raises(ValueError, match='binding'):
        review(C, *pair)


def test_effective_content_and_legacy_in_reference(pair):
    sources = pair[1]['normal']['sources']
    sources['dropins']['ssh.service.d/90-azazel-guard.conf'] = 'f' * 64
    with pytest.raises(ValueError, match='source drift'):
        review(C, *pair)
    for side in pair:
        side['recovery']['sources']['units'][LEGACY] = 'e' * 64
    pair[1]['normal']['sources'] = deepcopy(pair[0]['normal']['sources'])
    with pytest.raises(ValueError, match='source'):
        review(C, *pair)