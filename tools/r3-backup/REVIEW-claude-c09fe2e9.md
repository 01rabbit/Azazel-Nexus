# Claude Code 独立検証 — R3 バックアップ検証キット c09fe2e9（追加試験 b13610d9）

検証日 2026-12-17。実機・実データ・既存の鍵は使っていない。修正は Codex 側で行う。

## 環境

- Debian GNU/Linux 13 (trixie) コンテナ（使い捨て、arm64）、Python 3.13.5、GNU tar 1.35、GnuPG 2.4.7、zstd 1.5.7、acl・attr あり
- 一般ユーザー `rv`、`env -i PATH=/usr/bin:/bin`、新しい HOME と TMPDIR、TAR_OPTIONS なし
- root で試したのは、下の F4 だけ（`--cap-add SYS_ADMIN`）

## 結果（既存の試験と追加の試験を分けている）

| 対象 | 実行 | PASS | FAIL | ERROR | SKIP |
|---|---|---|---|---|---|
| 既存 `test_r3`（c09fe2e9） | 16 | 13 | 0 | 3 | 0 |
| 追加 `test_r3_followup`（b13610d9） | 14 | 12 | 1 | 1 | 0 |

- 既存の ERROR：`Checks.test_security`、`Checks.test_recovery`、`Checks.test_tar_policy`
- 追加の FAIL：`Views.test_states`（subtest `start='RESTORE_TESTED'`）
- 追加の ERROR：`Views.test_live_preservation`
- b13610d9 で `test_r3` を実行した結果は、c09fe2e9 と同じ（13 PASS / 3 ERROR）。
- ACL と往復の試験（`Roundtrip.*`）は、スキップせずに実行し、PASS した。

## 指摘

重大度の意味：**高** は試験が成り立たない、または R3 の実データには使えないもの。**中** は契約の不一致や、試験自体の誤り。**低** は既知の制約の確認。

| ID | 重大度 | 内容 | 再現 | 期待 | 実際 | R3 を止めるか |
|---|---|---|---|---|---|---|
| F1 | 高 | `SECURITY_FIELDS` が実装に定義されていない。`security()` は項目名を関数の中に直に書いている | `python3 -m unittest test_r3 test_r3_followup` | 試験がカウンターの巻き戻しを確かめる | 3 件の試験が `AttributeError` になる。巻き戻しの検査は1件も実行されていない | 止める（巻き戻し防止が未検証） |
| F2 | 中 | `inspect_tar(b"corrupt")` が `Blocked` でなく `tarfile.ReadError` を投げる | `test_r3_claude_probes.Probes.test_corrupt_tar_is_blocked` | `Blocked` | `ReadError: truncated header`。`test_tar_policy` はそこで止まり、その後の `LIMIT` の検査が実行されない | 止めない（中断する側に倒れる）。ただし例外の契約がずれている |
| F3 | 中 | 追加の試験 `Views.test_states` が自分自身と矛盾している。ループが `RESTORE_TESTED→READY` に `Blocked` を期待するが、最後の行ではそれを成功として扱う | `python3 -m unittest test_r3_followup.Views.test_states` | ループは `STEPS[:-2]` まで | `RESTORE_TESTED` で FAIL | 止めない（試験の誤り） |
| F4 | 高（実データ） | 作成と展開で `--xattrs-include` を指定していない。GNU tar は展開のとき、既定で `user.*` だけを戻す。#649 §2 は `--xattrs-include='*'` を求めている | root、CAP_SYS_ADMIN 付きで `trusted.r3` を付けて `capture`→`restore`（`Probes.test_trusted_xattr_survives_roundtrip_as_root`） | 一致する | `Blocked: restore drift` | 止める（`security.*` と `trusted.*` が戻らない） |
| F5 | 高（実データ） | 展開に `--no-same-owner` を使っている。#649 は所有権を保つことを求めている（README も既知の制約として書いている） | `Probes.test_restore_keeps_ownership`（静的な検査） | 所有権を保つ | 所有権を戻さない | 止める |
| F6 | 高（実データ） | `check_scope` は、保護された部分木を含む親を丸ごと拒否する。#649 のセット S（`/var/lib/azazel` から secrets を除いたもの、`/etc/azazel` からコミッショニングの区画を除いたもの）を表せない（COVERAGE の BT-007 G と同じ問題） | `Probes.test_scope_allows_state_tree_minus_secrets` | 除外つきで許す | `Blocked: protected tree` | 止める |
| F7 | 中 | 暗号化の方式が #649 と違う。キットは GPG の共通鍵による暗号化ファイル、#649 は LUKS2 のファイルコンテナ | 静的な確認 | どちらか一方に統一する | 不一致 | 方式が決まるまで止める（決まれば #649 側を合わせる） |
| F8 | 低 | `LIMIT` が 16 MiB で、メモリーに溜めてから大きさを確かめる。venv の規模には足りない（README は既知と明記） | 静的な確認 | 実データの規模でも使える | 合成データの規模に限られる | 実データでは止める |

## COVERAGE.md について

- 117 項目のうち 31 項目は、ERROR になった試験（`security`、`recovery`、`tar_policy`、`live_preservation`）に結び付けられている。1 項目（BT-087）は、FAIL した `test_states`（追加の側）に結び付けられている。F1〜F3 を直すまで、B（65 件）と A（37 件）の件数は実行で確かめた数ではない。
- G の 6 件と P の 9 件の扱いは、Codex 側の管理のとおりとする。F4〜F6 は G・P と重なるが、実際に動かして確かめたものとして載せた。

## 追加した試験

`test_r3_claude_probes.py`（Codex の 2 つの試験とは別のファイル）。5 件のうち 2 件は静的な検査で、2 件は root か一般ユーザーかで実行の有無が変わる。c09fe2e9 では 5 件すべてが FAIL か ERROR になる。直されれば PASS する想定。
