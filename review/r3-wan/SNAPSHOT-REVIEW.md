# Private remediation rehearsal

Use only in a trusted offline full clone with local main independently
verified against the signed candidate. The repository must not have grafts,
partial object stores or untrusted configuration. Do not send inventories
or object IDs to a public issue. No branch update is authorized here.

The proposed source for each replacement is the already reviewed final
tree, including modes and executable bits. Inspect both final trees and
the proposed common base independently for sensitive material first.
Never assume the absence of a pattern proves that a tree is clean.

snapshot_review.py reads a private JSON object on standard input. Provide
candidate and base full commit IDs, and before and after arrays for the
two reviews in matching order. Authorize these inputs out of band.
The result STRUCTURE_ONLY means local main matches, the base contains the
candidate, each proposed commit has exactly the one approved parent,
and both resulting trees equal their respective reviewed tips.
It does not attest tree contents, remote references, commit identities,
signatures, caches, forks, notifications or deletion. Inspect all metadata
and rerun independent private checks separately. No use of real media.

The test constructs a fictional candidate, base, exposed ancestor, two
corrected tips and two independent proposed objects. It proves the
unwanted ancestor is absent from the proposals while all original refs
are unchanged. Publishing those proposals alone would leave the old
objects accessible. Existing history, logs and discussions require
separate owner decisions and verification.

Invoke python3 -IB snapshot_review.py with JSON on stdin from outside
the repository. Use only a trusted copy of both scripts. An independently
verified candidate itself may serve as the common parent. For a later
base, inspect_range over candidate..base must also pass, including removed
blobs. A conservative hold is not an exception grant. Prefer the candidate
when the intermediate history cannot be independently cleared. Proposed
objects must have a single parent and plain author and committer identities.
Unexpected headers (including signature blocks) require separate review.
Dates are syntax checked. This is not a signer or identity verifier.
