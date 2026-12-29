"""F9 synthetic post-repair consistency only. No restore, approval or live IO.

The independent witness and verification flags are fixture assumptions, not
proof of provenance. Only the known 0.2.3 -> activated 0.2.4 -> repaired
0.2.4 path is modeled. Unknown and later builds require separate review.
"""
from io import BytesIO
import re

from azazel_r3_backup_review import canonical, require
from migration_policy import LEGACY, WEB

# Independent journal schema: do not import the Linux transition executor.
STEPS = ('prepared', 'slot-withdrawn', 'policy-exchanged', 'slot-promoted')
from recovery_points import POINTS, RANKS, _chain
from cprime_review import OLD, NEW

FIELDS = {'point', 'boot', 'audit', 'verified', 'ranks', 'floor', 'rev_seq',
          'revoked', 'restored_s', 'isolated', 'activation'}


def _check_history(points, witnesses):
    """Raise Blocked for inconsistent synthetic evidence."""
    require(type(points) is tuple and len(points) == 3 and
            type(witnesses) is tuple and len(witnesses) == 3, 'three checkpoints')
    prefix = prior = None
    for i, label in enumerate(POINTS):
        p, w = points[i], witnesses[i]
        require(type(p) is dict and p.keys() == FIELDS and p['point'] == label,
                'checkpoint schema/order')
        require(p['verified'] is True and p['isolated'] is True and
                p['restored_s'] is False and p['activation'] is True, 'hold')
        boot = p['boot']
        require(type(boot) is str and boot and boot == boot.strip() and
                all(boot != old['boot'] for old in points[:i]), 'boot')
        expected = ('0.2.3', OLD) if not i else ('0.2.4', NEW)
        require(p['floor'] == expected, 'unexpected floor')
        ranks = p['ranks']
        require(type(ranks) is dict and ranks.keys() == set(RANKS) and
                all(type(v) is int and v >= 0 for v in ranks.values()), 'rank')
        seq, revoked = p['rev_seq'], p['revoked']
        require(type(seq) is int and seq > 0 and type(revoked) is frozenset and
                revoked <= {OLD, NEW} and expected[1] not in revoked, 'revocations')
        if prior:
            require(all(ranks[k] >= prior['ranks'][k] for k in RANKS), 'rank regression')
            require(seq >= prior['rev_seq'] and revoked >= prior['revoked'] and
                    (seq > prior['rev_seq'] or revoked == prior['revoked']), 'revocation drift')
        raw = p['audit']
        require(type(raw) is bytes and raw, 'audit bytes')
        previous = prefix
        prefix = _chain((BytesIO(raw),), previous)
        count, (number, head), digest = prefix
        require(type(w) is tuple and len(w) == 8 and type(w[2]) is int and
                type(w[3]) is int and type(w[5]) is bytes and type(w[6]) is int and
                type(w[7]) is frozenset and
                w == (label, boot, count, number, head, digest, seq, revoked),
                'independent witness')
        require(not previous or count > previous[0], 'no new boot audit')
        prior = p


def review(points, witnesses, *, references, journal, views, repair):
    """Post-check only. Require independently pinned complete inventory digests.

    Views record active, staged, retained, external and exchange identities.
    Repair is an ordered, independently observed trace; never execute it.
    """
    _check_history(points, witnesses)
    require(type(references) is tuple and len(references) == 3 and
            all(type(d) is str and re.fullmatch('[0-9a-f]{64}', d) for d in references)
            and len(set(references)) == 3, 'inventory references')
    old, new, floor = references
    transaction = dict(contract='edge-slot-rehearsal/v1', old=old, new=new,
                       floor=floor, archive_pins=(OLD, NEW), policy_pins=(LEGACY, WEB))
    expected = tuple((step, canonical(dict(transaction, step=step)) + b'\n') for step in STEPS)
    require(type(journal) is tuple and journal == expected, 'incomplete slot journal')
    promoted = (new, None, old, WEB, LEGACY)
    require(views == ((old, new, None, LEGACY, WEB), promoted, promoted), 'slot inventory')
    require(repair == (('isolated', points[1]['boot']), ('revalidated', new),
                       ('reapplied-R-only', new), ('rebooted', points[2]['boot']),
                       ('verified', witnesses[2][5])), 'interrupted or unknown repair')
    return 'SYNTHETIC_FORWARD_ONLY_R3_HOLD'
