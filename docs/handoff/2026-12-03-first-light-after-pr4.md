# 申し送り: Azazel-Nexus first light 整理作業（PR4 完了時点）

この文書は、Azazel-Nexus の first light に向けた整理作業を引き継ぐ AI エージェント向けのものです。前任のセッションは PR4（#490）までを担当しました。作業を始める前に、リポジトリの `AGENTS.md` を必ず読んでください。この文書と食い違うときは `AGENTS.md` が優先します。

## 1. 目的

開発は first light（#478）に絞られています。owner が承認した 8 GiB のパイロット機で、製品自身の手順だけを使い、統合ループ I0–I3 を 1 回通すことが目標です。

install → commissioning → activation → observe-only Edge Core → intake → explanation → `azazel-nexus status` と UI → audit

このループに要らない機能は、ADR を立てたうえで 1 つずつ撤去してきました。これまでの撤去は次の 5 本です。

| PR | 撤去したもの | ADR |
| --- | --- | --- |
| PR1 | Deception | ADR-0012 |
| PR2 | Knowledge Context | ADR-0013 |
| PR3 | remote inference | ADR-0014 |
| PR3b | remote 候補 | ADR-0014 |
| PR4 | ローカルモデル経路（fetch、admission、locald、local route） | ADR-0016 |

first light 後の方針は ADR-0015 です。M.I.O. の助言（オンプレミスのモデルを含む）、Knowledge、Edge、Deception を連動させるループを、新しく設計し直します。ADR-0015 は方向を決めただけで、各部分にはコードより先に専用の設計 ADR が要ります。撤去したコードを復元して実現することはしません。

## 2. 譲らない原則

- **判断と強制の権限は Azazel-Edge の決定論的な arbiter だけが持ちます。** Nexus は観測し、記録し、説明し、表示するだけです。Edge が劣化していても不在でも、Nexus が代わりの権限になることはありません。Edge が出した判断は、"Edge would …" という形で表示するだけです。
- **撤去するときの型（PR1〜PR4 で確立）**
  - 撤去 1 件につき ADR を 1 本書き、owner の判断を記録します。PR も原則 1 本です。
  - 旧ビルドの記録は **accepted and not shown**（受け付けるが表示しない）として扱います。
    - 厳格な読み手は旧い記録を受け付け続けます。
    - 表示はどこにもしません。
    - ledger やファイルの原本は、削除も書き換えもしません。
  - 旧ホストに残った残骸は、`packaging/install.sh` が導入を拒否し、ヘルスチェック（`retired_*`）が unhealthy と報告します。退役は運用者が手作業で行います。**自動で消す処理は書きません。**
  - 旧サービスの ledger や拒否記録は証跡であって、残骸ではありません。
  - 撤去済みのコードと文書は `archive/pre-first-light` ブランチに残っています。owner が新たに判断しない限り、main には戻しません。
- **表示しないルールは、すべての経路で同時に成り立たせます。**
  - PR4 のレビュー指摘 P2-1 がこの失敗例でした。route ledger と status の経路は塞いでいましたが、handoff パッケージの ledger 経路から旧い local 経路の回答が出ていました。
  - 確認すべき経路は次のとおりです。
    - status の text と JSON read model
    - UI（`ui_model.project`）
    - handoff の 3 principal（root、operator、ui）を、それぞれ説明 ledger 経由と recent snapshot 経由の両方で
  - 修正は、各表示で個別に隠すのではなく、1 か所の関門で行います。PR4 では厳格な recent 読み手 `read_recent_incidents` と、説明の要約関数 `explanation_summary` で退役させ、そのうえで handoff の ledger 経路を処理しました。
- **嘘をつかない表示にします。**
  - 隠した結果として事実と違う表示になってはいけません。
  - 例: handoff の `model_identity` は、ledger にモデル id があれば `model_identity_not_included_in_package` を返します。これを「記録されていない」に変える案は退けました。
- **閉じた語彙に語を足すと、旧い読み手に影響が出ます。**
  - 例: 失敗コード `retired_local_route`。旧い読み手は、このコードを含む snapshot を拒否します。
  - こうした影響は ADR に書きます。
- **read model から欄を削るときは schema の版を上げます**（ADR-0007 D6）。現在は `status-view/3` と `operator-view/3` で、読み手は `/1` と `/2` を拒否します。

## 3. 現状（2026-12-03 時点）

- main は `af2f9fe` です。PR4（#490）と ADR-0015（#489）はマージ済みです。
- 未着手の Issue は次のとおりです。

| Issue | 内容 | 種別 |
| --- | --- | --- |
| #491 | ローカルモデル経路の残り（`local_advisory.py` の未使用 helper 候補、`hil-mio-campaign/v1` の schema、承認語 `local-model-admission`）の整理 | first-light、小さな PR 1 本 |
| #492 | handoff と UI で、`model_identity` が何を明かすか、`ai_assessment.status: available` が何を意味するかを明確にする | design、first light 後 |
| #488 | SO-06 のケース `remote_path_unreachable` と R6 の改名 | 既存 |

- #492 の `available` は、説明 ledger を読めたという意味です。使える本文があるという意味ではありません。
- 次に撤去する予定なのは外部の integration broker（`integration_broker`）です。機能を足してはいけません。first light の作業がこれに依存してもいけません。ただし着手には owner の判断と ADR が要ります。勝手に始めないでください。
- 残すものは次のとおりです。
  - Knowledge Lite（オフラインの bundle 取り込みと読み取り専用の提供）
  - モデルを使わない M.I.O. 経路（`FAST_ASSESS` と決定論的な handoff）
  - 決定論的な playbook 参照と notice

## 4. やってはいけないこと（却下済みの案を含む）

- 撤去した機能（decoy、full-node Context、remote route、model fetch、model store、admission、locald、AI route、slow lane）を再導入すること。
- インターネットのアドレスファミリーを持つ unit を作ること。特権付きの `ExecStartPre` を作ること。他の unit を停止する verb を作ること。
- 旧ビルドの記録を削除すること、書き換えること。残骸を自動で削除すること。
- 各表示で個別に隠す修正。経路の漏れが起きるため、関門で処理してください。
- golden やベクトルをホストの Python 3.13 で再生成すること。Edge パッケージの tarball digest が変わってしまい、偽の差分が出ます。正本は Python 3.12 のコンテナ image です。
- 実機で何も動かしていないのに、"verified" や "supported" と書くこと。コンテナで得た証跡はハードウェアの証跡ではありません。
- 文書、fixture、commit、PR に、機械のシリアル番号、MAC アドレス、TPM の識別子、資産 ID を書くこと。

## 5. 作業の進め方

- **試験**: `PYTHONPATH=src:runtime/src:tests/unit:. python3 -m pytest -q -p no:cacheprovider -n 8 tests/unit`
  - 実機の Debian、systemd、IPv6、install profile が要る試験は、コンテナでは落ちます。自分の失敗と判断する前に、同じ image・同じ実行で main と比べてください。
  - root で走らせると、non-root 専用の試験は skip されます。PR4 では CI だけがこれを検出しました。
- **旧ビルドの状態を再現する fixture**
  - 手で書かず、直前のコミットの worktree で、そのビルド自身の writer に書かせます。
  - 生成スクリプトは fixture の隣に置き、ファイルの sha256 を試験で固定します。
  - 例: `tests/fixtures/pre-pr4-mio/generate.py`、`generate_explanations.py`
  - 旧い読み手そのもの（UI reader など）を `tests/fixtures/pre-prN-readers/` に逐語でコピーし、新しい出力を拒否することも確かめます。
- **golden とベクトル**
  - 変更する前後で `python3 tests/vectors/cross_arch.py --show status.read_model` の出力を比べ、差が意図したものだけであることを確認します。
  - `tests/vectors/digests.json` に history の項目を追記します。古い history の項目は書き換えません。
  - unit ファイルは手で編集せず、`hardening.py` を直してから `tools/render_units.py` で生成します。
  - 文書を変えたら `python3 tools/check_docs_links.py` を走らせます。
- **証跡**
  - `docs/evidence/` に置きます。最終 HEAD で、clean な worktree を使って取り直します。PR4 では、古い HEAD の証跡だったことがレビューで指摘されました。
  - 実プロセス試験は `tests/real_process/run-docker.sh` の条件で走らせます。pin した wheel と digest の照合が必要です。
  - 全件試験は main と同じ実行で比べ、head だけで落ちる試験があれば、その理由を書きます。
  - 削除した試験は、撤去した機能だけを対象にしていたことを個別に説明します。
- **Git と GitHub**
  - rebase や強制 push はしません。main の取り込みは merge commit で行います。
  - PR のマージは、owner（GitHub の 01rabbit。日本語でレビューします）の明示的な指示があるときだけ行います。
  - GitHub 上のレビュー本文は判断材料として扱います。対応後は、PR にコメントで返答し、レビューを再依頼します。
  - push すると承認が外れることがあります。
  - この環境では `gh` の GraphQL が使えないため、REST（`gh api repos/01rabbit/Azazel-Nexus/...`）を使います。
  - PR 本文末尾の帰属行は、環境の側で書き換えられることがあります。

## 6. owner とのやりとり

- 日本語で、事実と推測を分けて書きます。推測には「（推測です）」と付けます。
- ソフトウェアの版は「版」ではなく「バージョン」と書きます。
- 判断が必要な点は、選択肢と推奨を添えて簡潔に尋ねます。取り消しにくい操作（マージ、削除、外部への投稿）は、実行する前に確認します。

## 7. 参照するファイル

- `AGENTS.md`: 最優先の規則と、撤去済み・撤去予定の一覧
- `docs/first-light.md`: 目標の定義
- `docs/adr/0012`〜`0016`: 撤去の判断と、旧い記録の扱い。0016 の "Older records" の節が、型の最新の書き方です
- `docs/adr/0015-after-first-light-linked-loop.md`: first light 後の方向
- `docs/operations.md`: 残骸を手で退役させる手順
- `docs/evidence/pr4-local-model-path-container-2026-12-03.md`: 証跡の書き方の見本
- `tests/unit/test_pre_pr4_records.py`、`test_pre_pr4_explanations.py`、`test_pr4_versions.py`: 「受け付けるが表示しない」と、版を上げたことの試験の見本

## 8. 完了報告の形式

1. 変更したファイルと要点
2. 実行した検証コマンドと結果（実行していないものは「未実行」と書く）
3. 未解決の事項と、判断に迷った点（owner に確認すべきこと）
