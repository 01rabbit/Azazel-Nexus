# R3 backup review · 0.7.1-review

Independent review handoff for [#642](https://github.com/01rabbit/Azazel-Nexus/issues/642) and [draft #649](https://github.com/01rabbit/Azazel-Nexus/pull/649).
Codex owns implementation here. Claude Code owns independent verification.
Base 47346be416563202d9b2e2664b7b3ebae2663de4. Branch codex/r3-backup-toolkit. Scope is this directory only.

This is a synthetic rehearsal. No production entry point, hardware evidence, release approval or installation procedure is provided. The earlier chat draft has been refactored into one module and a separate unittest suite. Subtests group related cases. The historical 117-case plan is not an execution count or a claim of full coverage.

## Claude Code 検証手順

使い捨ての Linux 開発環境で一般ユーザーとして実行してください。実機や実データ、既存の鍵、実機のマウントは使いません。GitHub から取得したこのディレクトリだけで検証できます。実行時のネットワークは不要です。

Use Python 3.11+, GNU tar with ACL and xattr support, GnuPG 2.2+ with gpg-agent, zstd and acl in /usr/bin or /bin. Use a private temporary filesystem supporting user xattrs, POSIX ACLs, setgid directories and symlinks. Use a short absolute TMPDIR path for agent sockets. Clear TAR_OPTIONS and use fresh HOME and TMPDIR. Run from tools/r3-backup.

```sh
python3 -m py_compile azazel_r3_backup_review.py test_r3.py
python3 -m unittest -v test_r3
```

Report branch HEAD, OS, versions, test count, PASS/FAIL/ERROR/SKIP, skip reasons and reproduction for each finding. A skipped roundtrip or ACL check leaves that feature unverified. Report severity, expected and actual result, and whether the finding blocks R3. Keep additional tests separate. No merge, deployment or release actions.

## Review boundaries

* Sandbox creates a synthetic service and relative link. GNU tar → zstd → symmetric GPG → integrity checks → isolated extraction → inventory comparison. Per-test passphrases and GPG homes are disposable. Treat the manifest digest as a separate trusted input for fault injection only.
* Pure checks cover policy byte drift, simulated mount boundaries, file and unit differences, ordered JSONL segments and backup/live/restored counters. They are not live system checks. The ledger compares exact record bytes and chain references without recomputing product event hashes. Counters and expiry do not authenticate approvals.
* Use only small self-generated archives in a private sandbox. External programs buffer output before the size check. Python preflight and GNU tar can differ. No untrusted input, competing writer, absolute venv link, real bind mount, preserved numeric ownership or privileged extraction is supported. The root path policy is not a sandbox.
* Before R3, independently review #649's actual write set, protected volumes and aliases, encrypted storage for configuration and state, policy equality before install, space and interruption handling, independent manifest trust, and compatibility of old software with current state. Preserve newer audit and approval records. Do not restore a state tree wholesale.
* Stop on a failed check. Disposable fixture results cannot authorize pilot work. No release signing key is needed.

Tests were not run by the author on the pilot. Independent Linux execution pending.
