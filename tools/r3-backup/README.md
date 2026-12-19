# R3 backup review · 0.10.0-review

Independent review handoff for [#642](https://github.com/01rabbit/Azazel-Nexus/issues/642) and [draft #649](https://github.com/01rabbit/Azazel-Nexus/pull/649).
Codex owns implementation here. Claude Code owns independent verification.
Base 47346be416563202d9b2e2664b7b3ebae2663de4. Branch codex/r3-coverage-followup. Scope is this directory only.

This is a synthetic rehearsal. No production entry point, hardware evidence, release approval or installation procedure is provided. The earlier chat draft has been refactored into one module and a separate unittest suite. Subtests group related cases. The historical 117-case plan is not an execution count or a claim of full coverage.

## Claude Code 検証手順

使い捨ての Linux 開発環境で一般ユーザーとして実行してください。実機や実データ、既存の鍵、実機のマウントは使いません。GitHub から取得したこのディレクトリだけで検証できます。実行時のネットワークは不要です。

Use Python 3.11+, GNU tar with ACL and xattr support, GnuPG 2.2+ with gpg-agent, zstd and acl in /usr/bin or /bin. Use a private temporary filesystem supporting user xattrs, POSIX ACLs, setgid directories and symlinks. Use a short absolute TMPDIR path for agent sockets. Clear TAR_OPTIONS and use fresh HOME and TMPDIR. Run from tools/r3-backup.

```sh
python3 -m py_compile azazel_r3_backup_review.py test_r3.py test_r3_followup.py test_r3_stream.py multi_root.py test_multi_root.py
python3 -m unittest -v test_r3 test_r3_followup test_r3_stream test_recovery_review test_recovery_points test_multi_root test_procedure_pair test_unit_scope test_layout_preflight
```

Report branch HEAD, OS, versions, test count, PASS/FAIL/ERROR/SKIP, skip reasons and reproduction for each finding. A skipped roundtrip or ACL check leaves that feature unverified. Report severity, expected and actual result, and whether the finding blocks R3. Keep additional tests separate. No merge, deployment or release actions.

## R3-A to F — multi-root synthetic trial

Run test_multi_root in a disposable Linux sandbox. Allow at least 512 MiB
free space, 25,000 free inodes, a short TMPDIR, GNU tar, readable
/proc/self/mountinfo, xattrs and local AF_UNIX inode creation. The tests
never listen, connect, mount or copy pilot data. They create private files
with invented names and synthetic payloads. Use only those fixtures.
The new manifest version is intentionally incompatible with older trials.

* A. MAX_MEMBERS is 8,192 for each set, including its root and synthetic
  ancestor directories. This applies to inventory, preflight, tar inspection
  and manifest acceptance. The combined 8 MiB manifest limit, depth 128,
  hardlink rejection and explicit tar byte budget remain independent gates.
* B. Only MultiRootPair accepts the specific path/target pairs in approved().
  These include synthetic interpreter links, masks, enable links and the
  relative lure alias. There is no blanket exception for absolute or parent
  paths. Never follow or execute links from the isolated stage. Do not
  grant these permissions to an arbitrary archive or a real machine.
* C. Eight declared synthetic S socket paths are checked with lstat, recorded
  in the plan and manifest context, and excluded from both inventory and
  GNU tar. A missing socket, wrong type, or any other special node blocks
  capture. A real mapping and regeneration evidence remain outstanding.
* D. Each role is one sandbox mirror with disjoint logical subtrees (ROOTS).
  Ancestors carry only the selected trees. The two archives preserve the
  hierarchy; verification compares tar names, types and link targets with
  the inventories. Only R is extracted. The separate single-root recovery
  classifiers are not multi-root installation authorization.
* E. The profile reads the current Linux mount namespace for its two private
  workspaces. Descendant mounts block capture, including same-device binds,
  except at the exact two protected S directory boundaries. Checkpoints
  compare mount IDs, device numbers and filesystem roots. This is snapshot
  checking, not isolation from concurrent mount changes. Nested mounts
  are tested using injected mountinfo only. Never mount inside a fixture.
* F. test_multi_root.shape builds 3,098 R entries including a 2,948-entry
  venv, and 728 S entries including eight sockets (720 archived). Payloads
  are 61,898,771 and 8,240,711 bytes. Protected sentinels are outside the
  counts. The fixture matches aggregate numbers, not actual names, content,
  distribution, ACLs, mount configuration or the full installer write set.
  The depths 10 and 5 are relative to the modeled venv and state roots.

The profile does not accept external source directories. It does not run
cryptsetup or establish LUKS2, read-only remount or deployment readiness.

## F7 and F8 (#651)

The owner selected LUKS2 for both sets under #649. StreamPair models only
the inside of that volume. Its temporary directory contains PLAINTEXT
synthetic fixtures. Never point it at real data. It cannot provision, unlock,
authenticate or remount a volume. GPG is confined to legacy small fixtures.

Use the new test_r3_stream suite with at least 160 MiB free in the sandbox.
StreamPair.capture requires an explicit combined tar byte budget. It pumps
GNU tar output in blocks of at most 256 KiB and rechecks both files before
publishing the pair. verify opens both files read-only. restore_runtime
checks both and extracts R alone into a fresh isolated directory. Pass the
returned manifest and separate trusted fingerprint in the same session.
This does not test a read-only filesystem, crash durability, actual key
recovery, or archival of protected volumes. The S inventory is recorded,
but no S extraction or logical replay is performed.

The cap is 8,192 per set including the root. Metadata remains in memory. Python peak
allocation checks exclude child processes and filesystem cache. The timeout
applies per tar process and cannot interrupt blocked filesystem operations.
No concurrent writers or hostile archives are supported. A real deployment
still requires separate volume checks, inventory sizing and recovery review.

## Review boundaries

* Sandbox creates a synthetic service and relative link. GNU tar → zstd → symmetric GPG → integrity checks → isolated extraction → inventory comparison. Per-test passphrases and GPG homes are disposable. Treat the manifest digest as a separate trusted input for fault injection only.
* Pure checks cover policy byte drift, simulated mount boundaries, file and unit differences, ordered JSONL segments and backup/live/restored counters. They are not live system checks. The ledger compares exact record bytes and chain references without recomputing product event hashes. Counters and expiry do not authenticate approvals.
* Use only small self-generated archives in a private sandbox. The legacy GPG path still buffers output and retains the 16 MiB limit. Python preflight and GNU tar can differ. No untrusted input, competing writer, arbitrary absolute link, real bind mount, preserved numeric ownership or privileged extraction is supported. The root path policy is not a sandbox.
* Before R3, independently review #649's actual write set, protected volumes and aliases, encrypted storage for configuration and state, policy equality before install, space and interruption handling, independent manifest trust, and compatibility of old software with current state. Preserve newer audit and approval records. Do not restore a state tree wholesale.
* Stop on a failed check. Disposable fixture results cannot authorize pilot work. No release signing key is needed.

Tests were not run by the author on the pilot. Independent Linux execution pending.

### Preflight and timeout handling

StreamPair.preflight(budget=...) reads fixture metadata without opening regular
files. For R and S it counts the root and included entries, logical payload
bytes and regular paths with multiple links. minimum is a lower bound with
GNU tar block padding. PAX, ACLs, xattrs, quotas and competing disk use can
still cause later failures. A clear report is never proof of sufficient space.
Capture checks both sets before starting tar and retains runtime limits.
Capture and isolated restore tar timeouts raise Blocked. Only the direct GNU
tar process is supported, without shell wrappers or helper subprocesses.

The fixture depth limit is 128 components relative to each root. It applies
to preflight, inventory and tar verification. Failed archive writes, flushes
and fsync raise Blocked with the underlying OS error retained as the cause.
Use the exception type and errno for diagnosis. Avoid logging sensitive paths.

### Fresh-session rehearsal (format 0.10.0-review)

The published pair contains R.tar, S.tar and canonical manifest.json. The
8 MiB metadata limit is independent of the two-tar budget. Allow additional
free space for the manifest and filesystem metadata. Older synthetic formats
are incompatible. Generate a new fixture to test this version.

Retain the expected SHA-256 returned by capture separately from the pair.
For a fresh synthetic session copy the three fixture files together to that
session's private mock-volume/pair as shown by test_resume_without_original_session.
Call resume(trusted) and pass the returned tuple to restore_runtime. The digest
must be the independent value for this exact trial. Never derive it from the
pair being checked. It authenticates bytes relative to that input only and
cannot on its own establish provenance or prevent replay of an older pair.

Resume checks the bounded manifest bytes before JSON parsing, the canonical
encoding, version, logical roots, role set and both tar files before adopting
the identity. Restore checks the pair again. This exercises separation from
the original in-memory object. It cannot certify a real reboot or unlock.
Do not use real backup data, external paths or live mounts.

This format also binds the logical roots, current mandatory exclusions, UTC
capture time and optional target_commit (40 lowercase hex digits). None
means an unbound synthetic trial. Time is descriptive only. A fresh session
must supply the same target and scopes. The exact tool version is required.
All directories from the sandbox root to the pair must be owner-only 0700.
Each pair file must be a single-link regular file with mode 0600 owned by
the effective test user. Verification uses pinned directory descriptors
and no-follow opens. This does not verify mount identity or prevent changes
by a writer with an already open descriptor. A quiescent fixture is required.

### Recovery classification rehearsal

Run python3 -m unittest -v test_recovery_review in the same environment.
recovery_review.review_runtime checks the published pair before comparing
relative R inventory names. Inputs are trusted synthetic observations, exact
target lists and simulated provenance (wheel RECORD or fixed installer paths).
The caller must attest to completion of both install steps and supply the
actual post-install inventory. A later listing cannot replace that evidence.
No independent installer or RECORD authentication is claimed.

The result is a review list only. It flags possible duplicate dist-info,
changed additions and metadata-only boundaries. It emits no commands and
never deletes or writes targets. Do not use its categories for automatic
rollback. It cannot assess live mounts, live state freshness or compatibility.

If step 6 evidence exists, a changed or removed target relative to that
snapshot goes to owner_review before considering file or directory recovery.
If the installation was interrupted without a post snapshot, baseline files
can be listed for manual review, but no addition can be attributed. A review
list covers a single R root. Never mix provenance across logical roots.

### Role correction

The default R label is /mock/runtime. Under #649 both /etc/azazel and
/var/lib/azazel belong to S, together with /var/lib/private/azazel/lure.
R cannot overlap any of these paths or the selected S root. Exercise
commissioning and secrets exclusions in separate S fixtures. Older trials
used /etc/azazel as an R exclusion example and must not be used as evidence
for the #649 role mapping. StreamPair models one root per role. MultiRootPair uses the layout below.

### Installer writes inside S (RO1)

state_write_review reports a narrow set of observations for one S root per
call. For /etc/azazel provide the independently established packaged policy
SHA-256. Missing or differing policy content blocks the comparison. Compare
the packaged and installed bytes separately before installation. Report
policy metadata drift, the profile directory, legacy proposal removals and
the signature separately. For /var/lib/azazel report the unmask record and
its temporary file, including a pending unchanged record. Never infer that
an unmask event was logged from the presence or absence of either file.
The output is neither a complete S diff nor authorization to restore, remove
or rewrite anything. Keep S unchanged pending owner review of #649.

### Three recovery checkpoints (#649 §4)

Run python3 -m unittest -v test_recovery_points. recovery_points.review_points
takes three synthetic observations (backup, before recovery, after recovery).
Each supplies an ordered list of complete binary JSONL segments starting at
the same initial record. Supply fresh streams for every call. It checks
exact byte prefixes, continuity, declared heads, externally verified flags,
five nondecreasing synthetic ranks, previous build and both package versions,
and restored activation including the current-boot oneshot result. Records
are read one at a time with a 1 MiB row bound. It returns the three counts.

This does not authenticate audit events or map real product objects to
ranks. The caller provides independent compatibility, verification, expected
units, previous full SHA, package versions and boot observations. The fixture
is stricter than a partial retained log and cannot certify a real recovery.
The older recovery_review function in the original module remains a small
synthetic predicate and does not implement these additional checks.

### MR1 and L1 regression checks

Resolve TMPDIR before creating private workspaces. Capture, mountinfo
comparisons and cleanup use the same canonical workspace paths. This
does not protect against concurrent namespace changes during a scan.

The two sets can fit the member limits and still exceed the combined
8 MiB manifest limit. Preflight reports inventory_bytes per set and
manifest_minimum for the pair. The estimate includes escaped JSON names,
link targets, attribute names and fixed-width placeholder hashes. No
attribute values or regular file contents are read. Actual tar sizes may
require additional decimal digits. The final encoded size check still
applies before publication. Use a UTF-8 capable filesystem with 255-byte
names for the long-name regression.

### #649 CS1/CS3 — ProcedurePair

The synthetic procedure profile adds the R directory record to the
digest-bound manifest under context.runtime_permissions. Its six example
paths are labels in a separate disposable tree. No host path argument is
accepted. Only the directory UID, GID, mode and POSIX access/default ACLs
are read via no-follow directory descriptors. No children or user xattrs
from this tree enter either tar. The S tree remains independent.

review_permissions compares a verified trial with current synthetic evidence.
It never writes permissions or replays contents. Without an independent post
record, differences require owner review. If the observed snapshot drifts
before capture completes, discard the session and start a fresh trial.
This is a rehearsal of the record format, not a complete inventory of #649,
a real Mission Pack observation, or authorization to change a live system.

### #649 CS2 — UnitPair

UnitPair extends ProcedurePair for synthetic unit selection. Use the
test_multi_root.populate helper. Its exact link table is independent of
the host. The original MultiRootPair still models the measured totals
without selection. Do not pass host directories to either profile.

Only azazel-prefixed top-level entries under the local and vendor unit
directories, their drop-ins, and the explicitly approved fixture enable
links are included. Unknown project enable links and aliases to project
units in either top-level unit directory or their immediate wants directories
block the trial for review. The scan checks each link's literal final name
without following it. A chain whose last hop is outside these directories
is not resolved. An unrelated
subtree is pruned before inventory and excluded literally from GNU tar.
The exclusion list must remain stable through capture and fit a 64 KiB
argument budget. Resume verifies the selected inventory independently of
the source tree. The example does not infer a real unit allowlist or
change systemd. Unknown hosts, aliases and links require separate review.

### Offline software layout preflight

See [LAYOUT.md](LAYOUT.md) for the generic metadata comparator and a
fictitious example. Only use generated fixtures for independent tests.
No host reference or observed data belongs in this repository.

## Policy stop condition

`upgrade_review.upgrade_review` rehearses the documented R3 policy stop using
two synthetic byte strings and an independently supplied attribute comparison.
Run `python -B -m unittest test_upgrade_review` from this directory in the
disposable checkout. A mismatch, missing copy, oversized input (above 1 MiB)
or unconfirmed attributes stops the upgrade rehearsal before capacity planning.
Exact equality says nothing about policy validity. It cannot clear a health or
layout block. This function has no filesystem inputs or installation authority.

A web-only package compared with an earlier SSH-enabled policy must stop.
Keep the original and obtain an explicit migration decision. Never change
the installed copy to make the comparison pass. The standalone layout CLI,
backup and recovery remain independent. No installer calls this helper.
