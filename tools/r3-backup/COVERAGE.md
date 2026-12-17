# R3 review coverage follow-up

Base [c09fe2e9](https://github.com/01rabbit/Azazel-Nexus/commit/c09fe2e9a7c9bcc91ac529a38410ae0dd585304f) remains the independent review target. This branch adds tests only and does not change the fixture implementation. Related work [#642](https://github.com/01rabbit/Azazel-Nexus/issues/642) and [#649](https://github.com/01rabbit/Azazel-Nexus/pull/649).

## Claude Code への引き継ぎ

先に元の16メソッドを実行し、結果を分けて記録してください。続いて追加分を実行します。[README](README.md) と同じ使い捨てLinux環境で、一般ユーザーとしてこのディレクトリから実行してください。実機・本番データ・既存の鍵は使用しません。

```sh
python3 -m unittest -v test_r3
python3 -m unittest -v test_r3_followup
```

Report HEAD, versions, PASS/FAIL/ERROR/SKIP and the failing subtest or assertion. No local execution by the author. These are static mappings of test intent, not measured coverage. A mock predicate does not establish that the real backup path enforces it.

## How to read the table

BT-001 to BT-097 reconstruct the historical method order across the chat drafts. BT-098 to BT-117 retain their explicit IDs. Repeated requirements count separately. BT-113 preserves both versions of its intent. Test names omit the test_ prefix.

* B (65) existing assertion or equivalent in test_r3.py
* A (37) additional assertion in test_r3_followup.py
* P (9) partial or proxy only, including follow-up work
* G (6) gap in the review implementation

Prioritize enforcing protected-tree exclusion and mount boundaries in capture, gating restore on verified state and handling failed stages. Resource limits must act before buffering. Keep absolute links denied in this fixture. Real venv compatibility needs a separate policy decision. No green result here authorizes deployment.

| ID | Intent | Mapping | Test or limitation |
|---|---|---|---|
| BT-001 | unchanged tree | A | tree_change |
| BT-002 | content change | B | inventory |
| BT-003 | removal | A | tree_change |
| BT-004 | addition | A | tree_change |
| BT-005 | mode change | B | inventory |
| BT-006 | link change | B | inventory |
| BT-007 | subtree exclusion | G | scope rejects whole tree only |
| BT-008 | FIFO | B | inventory |
| BT-009 | xattr drift | A | xattr_change |
| BT-010 | UID drift | A | inventory_delta |
| BT-011 | GID drift | A | inventory_delta |
| BT-012 | valid chain | B | segment_and_prefix |
| BT-013 | append | B | segment_and_prefix |
| BT-014 | truncate | B | segment_and_prefix |
| BT-015 | sequence gap | A | ledger_boundaries |
| BT-016 | broken reference | B | bad_rows |
| BT-017 | rewritten row | B | segment_and_prefix |
| BT-018 | incomplete line | B | bad_rows |
| BT-019 | missing fields | B | bad_rows |
| BT-020 | multiple segments | B | segment_and_prefix |
| BT-021 | unchanged counters | A | live_preservation |
| BT-022 | renewal | B | security |
| BT-023 | approval rollback | B | security |
| BT-024 | generation rollback | B | security |
| BT-025 | epoch rollback | B | security |
| BT-026 | missing counter | A | live_preservation |
| BT-027 | boolean counter | B | security |
| BT-028 | expired approval | B | expiry |
| BT-029 | naive timestamp | B | expiry |
| BT-030 | valid approval | B | expiry |
| BT-031 | audit failure | B | recovery |
| BT-032 | unknown compatibility | B | recovery |
| BT-033 | stable capture | B | roundtrip |
| BT-034 | runtime changed | B | capture_drift |
| BT-035 | append during capture | G | ledger prefix only, no capture coordination |
| BT-036 | staged match | B | roundtrip |
| BT-037 | incomplete stage | P | restore_checks simulates wrong inventory only |
| BT-038 | renewal retained | A | live_preservation |
| BT-039 | rollback in recovery | A | live_preservation |
| BT-040 | compatibility unresolved | B | recovery |
| BT-041 | normal tar | B | tar_policy |
| BT-042 | absolute member | B | tar_policy |
| BT-043 | parent traversal | B | tar_policy |
| BT-044 | duplicate | B | tar_policy |
| BT-045 | relative escape | B | tar_policy |
| BT-046 | absolute link | B | tar_policy |
| BT-047 | link ancestor | B | tar_policy |
| BT-048 | FIFO in tar | B | tar_policy |
| BT-049 | device | B | tar_policy |
| BT-050 | hardlink | B | tar_policy |
| BT-051 | member size limit | P | member_limits checks whole tar only |
| BT-052 | corrupt tar | B | tar_policy |
| BT-053 | empty tar | B | tar_policy |
| BT-054 | existing stage | A | destination_collision |
| BT-055 | valid restore | B | roundtrip |
| BT-056 | compression roundtrip | A | transport |
| BT-057 | encryption roundtrip | B | roundtrip |
| BT-058 | incorrect password | B | damage_and_mixup |
| BT-059 | modified ciphertext at GPG | A | transport |
| BT-060 | truncated ciphertext at GPG | B | damage_and_mixup |
| BT-061 | empty ciphertext | A | transport |
| BT-062 | short password | A | bad_password |
| BT-063 | newline in password | A | bad_password |
| BT-064 | oversized encryption input | G | tool output cap only |
| BT-065 | digest changes | A | transport |
| BT-066 | ciphertext differs | A | transport |
| BT-067 | full cycle | B | roundtrip |
| BT-068 | restored bytes via digest | B | roundtrip |
| BT-069 | damaged ciphertext outer hash | B | damage_and_mixup |
| BT-070 | wrong trusted digest | B | damage_and_mixup |
| BT-071 | wrong passphrase | B | damage_and_mixup |
| BT-072 | wrong plaintext digest | A | restore_checks |
| BT-073 | inventory mismatch | A | restore_checks |
| BT-074 | existing staging path | A | destination_collision |
| BT-075 | unchanged source | B | roundtrip |
| BT-076 | second restore | B | roundtrip |
| BT-077 | commissioning mount | A | scope_descendants |
| BT-078 | commissioning child | A | scope_descendants |
| BT-079 | secrets alias | B | scope |
| BT-080 | data backing path | A | scope_descendants |
| BT-081 | normal path | A | scope_descendants |
| BT-082 | similar prefix | A | scope_descendants |
| BT-083 | parent traversal | B | scope |
| BT-084 | root rejected | B | scope |
| BT-085 | normal step | B | states |
| BT-086 | incomplete to ready | B | states |
| BT-087 | invalid to verified | A | states |
| BT-088 | captured to ready | B | states |
| BT-089 | reject unverified restore | P | states only, no state gate on restore |
| BT-090 | ready candidate | P | states only, no state gate on restore |
| BT-091 | renewal kept | A | live_preservation |
| BT-092 | stale approval after recovery | A | live_preservation |
| BT-093 | epoch after recovery | B | security |
| BT-094 | one second before | A | approval_boundaries |
| BT-095 | exact expiry | B | expiry |
| BT-096 | one second after | A | approval_boundaries |
| BT-097 | invalid timestamp | B | expiry |
| BT-098 | access ACL | B | acl |
| BT-099 | default ACL | B | acl |
| BT-100 | setgid directory | B | metadata |
| BT-101 | absolute Python link allowance | G | all absolute links intentionally blocked |
| BT-102 | bind mount rejection | P | scope uses supplied paths only |
| BT-103 | incomplete set blocked | P | states only |
| BT-104 | free space preflight | G | no capacity API |
| BT-105 | child process cleanup | G | no pipeline manager |
| BT-106 | metadata tampering | B | damage_and_mixup |
| BT-107 | backup mixup | B | damage_and_mixup |
| BT-108 | rotated prefix lost | A | ledger_boundaries |
| BT-109 | new Python module | A | tree_change |
| BT-110 | unit definition drift | A | inventory_delta |
| BT-111 | numerical owner drift | A | inventory_delta |
| BT-112 | time floor regression | B | security |
| BT-113 | stream limit and corruption | P | transport tests corruption, no bounded stream reader |
| BT-114 | config drift during capture | P | capture_drift covers runtime only |
| BT-115 | interrupted restore | P | recovery flag only, no retry protocol |
| BT-116 | unexpected enabled unit | B | recovery |
| BT-117 | live ledger preserved | A | live_preservation |
