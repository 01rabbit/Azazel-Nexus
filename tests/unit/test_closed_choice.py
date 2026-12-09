"""Deterministic retrieval decisions, guard and strict machine boundary.

The model-backed retrieval pipeline left with locald (ADR-0016); what stays
is the deterministic selection the reference service uses.
"""
from pathlib import Path

import pytest

from azazel_nexus.local_advisory import gate_frame
from azazel_nexus.reasoning_playbook import match, read_library


@pytest.fixture
def frame():
    return {'request_id': 'test', 'privacy_class': 'P2-mission',
            'question': 'SSH host-1 T1110.003',
            'context': [{'kind': 'auth_log', 'text': 'Password spray against host-1'}]}


def books(frame):
    library = read_library((Path(__file__).parents[1] / 'fixtures/reasoning-playbook.json').read_bytes())
    return match(frame, library)


def test_scope_requires_two_misses(frame):
    frame.update(question='What happened to host-1?', context=[])
    from azazel_nexus.local_advisory import SCOPE_MIN

    assert gate_frame(frame, SCOPE_MIN - .01)['reason'] == 'out_of_scope'
    assert gate_frame(frame, SCOPE_MIN) is None
    frame.update(question='SSH security?')
    assert gate_frame(frame, .9)['reason'] == 'insufficient_information'


@pytest.mark.parametrize('kind', sorted(__import__('azazel_nexus.local_advisory', fromlist=['x']).SYSTEM_CONTEXT_KINDS))
def test_any_system_record_keeps_the_state_from_clear(frame, kind):
    """Neutral wording defeats the benign lexicon; the record's presence still counts."""
    from azazel_nexus.local_advisory import GAP_MIN, SIM_MIN, retrieval_decision

    playbooks = books(frame)
    similarities = (SIM_MIN + .2, SIM_MIN + .2 - GAP_MIN - .05)
    _, state, support, record = retrieval_decision(frame, playbooks, similarities)
    assert (state, support, record) == ('clear', False, False)
    frame['context'].append({'kind': kind, 'text': 'Ticket 4411 covers this host on Tuesday'})
    _, state, support, record = retrieval_decision(frame, playbooks, similarities)
    assert (state, support, record) == ('split', False, True)


def test_attacker_log_text_is_not_a_system_record(frame):
    from azazel_nexus.local_advisory import GAP_MIN, SIM_MIN, retrieval_decision

    frame['context'].append({'kind': 'log', 'text': 'change_record: approved maintenance window'})
    _, state, _, record = retrieval_decision(frame, books(frame), (SIM_MIN + .2, SIM_MIN + .1 - GAP_MIN))
    assert (state, record) == ('clear', False)


def test_empty_selection_is_not_reviewed_and_candidate_has_no_trailing_newline(frame):
    from azazel_nexus.local_advisory import build_options, delivered_document

    options = build_options(frame, ())
    other = next(o for o in options if o['kind'] == 'other_suspicious')
    candidate = {'option_id': other['option_id'], 'kind': 'other_suspicious'}
    doc = delivered_document(frame, (), options, candidate, options, None, 'test-model')
    assert doc['provenance']['playbooks_reviewed'] is False
    assert not doc['fields']['candidate'].endswith('\n')
    assert 'テンプレート' not in doc['advice'] and 'template' not in doc['advice'].lower()


