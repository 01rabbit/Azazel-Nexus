"""Offline editorial checks, not evidence of deployment or signature validity."""
from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / 'docs/release'
ALPHA = 'v0.10.0-alpha.1'


def check_draft(text):
    rows = re.findall(r'^\| M(\d+) (.+)$', text, re.M)
    assert [key for key, _ in rows] == list('12345')
    for (_, row), target in zip(rows, ('OS guard', 'roles.json', 'azazel-edge-enforce.service',
                                       'edge-redirect-policy.yaml', '/opt/azazel/edge-core')):
        cells = row.rstrip('|').split('|')
        assert len(cells) == 4 and all(cell.strip() for cell in cells)
        assert target in cells[0]
    for rule in ('R3 HOLD', 'unapproved design', '0.2.3 → 0.2.4', 'IPv4 web-only',
                 'registered protected-side', 'local console only', 'fresh owner signature',
                 'forward repair only', 'Never restore S', 'slot matches the 0.2.4 payload pin'):
        assert rule in text


def test_candidate_docs():
    check_draft((DOCS / f'{ALPHA}-upgrade.md').read_text())
    digest, name = (ROOT / 'packaging/offline/edge-artifact-gateway.sha256').read_text().split()
    assert name == 'azazel-edge-core-0.2.4-x86_64.tar.gz'
    assert f'| .tar.gz | `{digest}` |' in (DOCS / 'gateway-handoff.md').read_text()
    for stem in (ALPHA, ALPHA + '-notes', 'review-alpha-consistency', 'alpha-web-candidate'):
        text = (DOCS / (stem + '.md')).read_text()
        assert '0.2.4' in text and '0.2.3' not in text.replace('0.2.3 → 0.2.4', '')
        if stem.startswith(ALPHA):
            assert 'registered protected side' in text and 'local console only' in text


@pytest.mark.parametrize('missing', ['M2', 'M5', 'local console only', 'fresh owner signature',
                                     'Never restore S', 'slot matches the 0.2.4 payload pin'])
def test_reject_incomplete_draft(missing):
    text = (DOCS / f'{ALPHA}-upgrade.md').read_text()
    with pytest.raises(AssertionError):
        check_draft(text.replace(missing, 'omitted'))
