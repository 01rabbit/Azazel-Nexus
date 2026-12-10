# フィールドコンソール（試作）

試験用タブレット（the pilot tablet）の上で動かす、操作者向けの小さな画面です。
Nexus のパッケージの外、`tools/field_console/` に置いています。ネットワークの
設定を root で書き換えるため、観測・説明・表示だけを受け持つ Nexus の本体には
入れられないからです。判断と遮断は Edge だけが行い、この画面は Edge の判断を
変えません。

ハードウェアの上ではまだ動かしていません。以下は実装した内容の説明で、
実機で確かめた結果ではありません。

## 画面

左のメニューは、ダッシュボード、SOC セキュリティ、NOC ネットワーク、連携ループ、
持続、復旧、ネットワーク割り当て の順です。ダッシュボードから復旧までのうち
連携ループを除く五つは、Field COP（#523、試作は PR #535）の五つの画面
（統合、SOC、NOC、持続、復旧）を移したものです。連携ループは SOC・NOC の
次に置きました（オーナーの指定）。見た目は #535 のスタイルシートをそのまま使い、
上の切り替えで「現場／詳細」と「昼／夜」を選べます。既定は現場と昼です。
タッチ端末では八つのメニューが 563 px の高さに収まるよう、一行を 60 px
（2 倍表示で約 13 mm）にし、名前が一行に収まる幅をメニューに取っています
（Field COP は五つで 100 px）。
状態の色は、正常を細い縁と緑の文字だけで控えめに描き、注意・警告は塗りの札と
太い縁と淡い地、未確認は破線と灰の地で目立たせます。

**Field COP の五画面**は、#535 の `app.js` の画面部分を `static/cop.js` に移した
ものです。配置・部品・色・文言は #535 のままで、表示する語はすべて日本語に
しました（`NOT MEASURED` は「未測定」、DAY/NIGHT は「昼／夜」など）。ユニット名、
Edge・Knowledge Lite・M.I.O.・Nexus などの固有名、システムの識別子、ノード自身が
書いた英語の原文（「原文」と示します）はそのまま残ります。状態語の横の機械用の
コードは「詳細」のときだけ出ます。五画面とも 5 秒ごとに同じ
`GET /api/dashboard` を読み直します。

- データは Field COP と同じ `azazel-nexus/ui-model/1` です。コンソールは
  `/opt/azazel-nexus/venv/bin/python` で `nexus_view.py` を動かし、導入済みの
  `azazel-nexus status --json` と `setup --json` を読んで、導入済みの
  `ui_model.project` で組み立てます（root で読むので、UI 用の写しではなく
  操作者用のスナップショットを読みます）。観測の準備ができている文書は
  ui_serve と同じく使い回しません。
- 資源（電池の残量と充電状態、CPU のパッケージ温度と CPU 自身の上限、
  メモリ、負荷の待ち時間）はコンソールが `/proc` と `/sys` から直接読みます。
  読み手は #535 の `host_resources.py` の写しです。導入済みの版には温度の上限が
  まだ無いことがあるため、この読み取りで `resources` を置き換えます。
  保存先の空きは status の `storage`（読んだ時点の statvfs）のままです。
- 色の決まりは #535 のままです。残りの割合は 30% 未満が赤、60% 未満が黄、
  60% 以上が緑です。温度は CPU 自身の `crit` 以上で赤、`high` 以上か
  スロットリングの回数があれば黄、上限か回数が読めてその下なら緑です。
  読めなかった値は灰色で「未取得」と出し、緑にはしません。
- ユニットの表し方だけは #535 から変えています。監査の枠は、統合ループで監査の
  記録を書く `azazel-auditd-loop` を出します（起動時の補助
  `azazel-auditd.service` は設計どおり止まっています。docs/operations.md）。
  設計どおりふだん止まっている補助（有効化処理、監査の起動時補助、
  コミッショニング、一回きりの確認、タイマーで動く観測、要求時だけ動く UI）が
  止まっているときは「待機」と出し、「動いている機能」の数に入れません。
  この構成に無いユニット（not-found）と systemd が読み込んでいないユニット
  （not-loaded）も中立の印で出し、数に入れません。失敗はどのユニットでも失敗、
  読めなかった状態は不明のままで、緑にはしません。

SOC 画面の M.I.O. の枠は二段です。上は本体（Nexus）の読み取りモデルから決まる
案内で、本体に AI の提供元が無いときは「本体：決定論の案内（AI ではない）」と
印を付けます。下は M.I.O. の試作が書いた最新の助言の記録で、経路の印
（端末内モデル／外部（無効）／モデルなし）、モデル名、仮説、足りない証拠、
M.I.O. が勧める確認、M.I.O. に渡した Knowledge の技法、入力に無い値の警告、
デモ入力の印を出します。画面は `/api/advice` でこの記録だけを読みます。

Field COP から移していないもの: 表示モードの標準・FOCUS・WALL、ログインと
セッション、インシデントの引継ぎパッケージの取り出しと保存（ui_serve の
`/api/handoff` に依存します。SOC の各インシデントには、取り出せないことだけを
示します）。

**連携ループ**は、上流 → Edge ゲートウェイ（観測）→ 取り込み → 説明 →
Knowledge Lite → M.I.O. 助言 → 監査 の順にノードを並べた図です。各ノードの
状態は次の場所から読み、読めなかった値は「不明」と出します。

- `systemctl show` の ActiveState と SubState（ゲートウェイ、取り込み、説明、
  Knowledge Lite、M.I.O.、監査、Ollama の各ユニット）
- `/opt/azazel-nexus/venv/bin/azazel-nexus status --json`
- Ollama の `/api/tags` と `/api/ps`（127.0.0.1:11434）
- `/var/lib/azazel/run/incident-explain-status/` の `recent.json` と `status.json`
- `/var/lib/azazel/field-console/advice/` の一番新しい JSON（M.I.O. の試作が書く助言。
  `azazel-field-console/mio-advice/v2` では、経路〈端末内モデル／外部（無効）／モデルなし〉、
  モデル名、M.I.O. の結果、仮説、足りない証拠、M.I.O. が勧める確認を出します）

ノードの間の線は、両端のユニットが active のときだけ緑の実線になります。
「動作中」は systemd がそう報告しているという意味で、機能が正しく働いている
ことまでは言っていません。Deception のノードは「設計段階（ADR-0023 提案）・未実装」
と表示するだけで、何も動かしません。ノードの小見出しと状態語は日本語で出します。10 秒ごとに読み直します。

**ネットワーク割り当て**では、`/sys/class/net` から物理的な機器を探し、
それぞれに「外部（上流）」「内部」「使わない」のどれかを選んで反映します。
MAC アドレスは画面にも記録にも出しません。

| 機器 | 呼び名 |
| --- | --- |
| 本体の有線 | 本体 LAN |
| USB の有線（キーボードドック） | キーボード LAN（複数あれば番号付き） |
| 本体の無線 | 本体 Wi-Fi |
| USB の無線 | 外付け Wi-Fi |

## 割り当ての決まり

- 外部（上流）はちょうど一つです。NetworkManager が扱い、有線なら DHCP、
  無線なら SSID とパスフレーズを入力します。本体 Wi-Fi がすでに
  NetworkManager で接続済みなら「今の接続をそのまま使う」を選べます。
- 内部の有線は br0（172.16.0.254/24）に入ります。保護側の LAN は
  172.16.0.0/24 で、DHCP と DNS は既存のゲートウェイの dnsmasq のままです。
- 内部の Wi-Fi は一つまでで、hostapd のアクセスポイントになります。
  アクセスポイントになれない無線は内部にできません。hostapd の設定は
  `interface=` の行だけを書き換えます。
- 「既定に戻す」は、本体の機器を内部に、キーボード側の機器を外部にする案です。
  外部は一つだけなので、キーボード LAN にリンクがあればそれを、無ければ
  外付け Wi-Fi を外部にし、残りは「使わない」にします。既定と違う選び方も
  そのまま反映できます。

「計画を確認」を押すと、書き換えるファイルと実行するコマンドと注意が並びます。
SSH に使っている機器を内部や「使わない」にすると接続が切れること、役割を
変えたら Edge の観測の再コミッショニング（`observation_identity_changed`）が
必要なこと、内部の Wi-Fi か有線が無いと Edge の観測の前提を満たさないことを、
ここで知らせます。

パスフレーズは root だけが読める
`/etc/NetworkManager/system-connections/azazel-uplink.nmconnection`（0600）に
だけ書きます。画面への再表示、ログ、コマンドの引数、記録には残しません。
ただし hostapd の設定と同じく、バックアップの中には元のファイルの写しが
残ります（root だけが読める 0700 のディレクトリです）。

## 反映と元に戻す仕組み

1. 触るファイルをすべて
   `/var/lib/azazel/field-console/netroles/backup-<UTC 時刻>/` に写します。
2. 何かを変える前に、180 秒後に自動で元に戻すタイマー
   （`systemd-run --unit=azazel-netroles-rollback`）を作ります。作れなければ
   何も変えません。
3. ファイルを書き、`systemctl daemon-reload`、`networkctl reload`、
   `nmcli general reload` と上流の接続、ゲートウェイの 3 ユニットの再起動を
   順に行います。
4. 画面に残り秒数と「この設定で確定」が出ます。確定するとタイマーを止めます。
   確定しなければ、バックアップを元どおりに戻し、新しく作ったファイルを消して、
   同じユニットを再起動します。

反映、確定、元に戻す操作は、それぞれ
`/var/lib/azazel/field-console/netroles/journal.jsonl` に一行ずつ記録します。
選んだ役割は `/etc/azazel/field-console/network-roles.json` に残ります
（機器名、呼び名、役割だけ）。

ブラウザが無くても同じことができます。

```sh
sudo python3 -I tools/field_console/netroles.py list
sudo python3 -I tools/field_console/netroles.py plan --role enp1s0=internal --role wlan0=external --keep-current
sudo python3 -I tools/field_console/netroles.py apply --role ... [--ssid SSID] [--passphrase-stdin]
sudo python3 -I tools/field_console/netroles.py confirm
sudo python3 -I tools/field_console/netroles.py rollback [BACKUP_DIR]
```

## ダッシュボードの連携ループ図

ダッシュボードの最初の画面は、全体の判定の一文と連携ループ図の 2 つです。ループ図は 1 観測（Edge ゲートウェイ）→ 2 受付・説明（Nexus）→ 3 参照（Knowledge Lite）→ 4 助言（M.I.O.）→ 5 確認（運用者）→ 6 判断・遮断（Edge）の順に輪で描き、下に監査と、まだ実装していない Deception を置きます。各段の状態は、status の読み取りモデル、`systemctl show` 1 回、Ollama、助言の記録から、その回に読んだものです。読めなかったものは「不明」です。

1〜4 と監査のどれかが注意・停止・不明なら、上の一文もそれに合わせます。セットアップの続きのように急がない「次にすること」は、ループ図より下に小さく出します。出所の説明と、Edge Core を描いたサービス状況図は「詳細」に移しました。

## M.I.O. 設定

メニューの「M.I.O. 設定」で、M.I.O. が助言を作るときに使う AI を選びます。選べるのは「端末内モデル」（この端末の Ollama。使うモデルと試す順番も選ぶ）と「モデルなし」です。外部の AI は、使う許可の仕組みができるまで選べません。

反映すると、`/etc/azazel/field-console/mio-route.json` を root 所有、0644 で書き換えます。助言の試作（`tools/mio_advise.py`）はインシデントごとにこのファイルを読むので、次の助言から変わります。変更は前後の値とともに `/var/lib/azazel/field-console/mio-route/history.jsonl` に追記します。画面はファイルを助言の試作と同じ検査で読み、読めないときは「モデルを使いません」と表示します。

使える語とモデルの一覧は `tools/field_console/mioroute.py` と `tools/mio_advise.py` の両方にあり、同じでなければなりません。どの設定でも、判断と遮断は Edge だけが行います。

## 起動と開き方

タブレット上で、リポジトリのチェックアウトから root で入れます。

```sh
sudo sh tools/field_console/install.sh
```

`/opt/azazel-field-console` に写し、`azazel-field-console.service` を有効にします。
待ち受けは 127.0.0.1:8450 だけです。

手元の端末で見た目だけ確かめるときは、保存済みの read model を使えます
（画面に fixture 表示と出ます）。

```sh
python3 -I tools/field_console/server.py --port 8462 \
  --nexus-python <azazel_nexus を import できる python> --nexus-path "$PWD/src" \
  --fixture tests/fixtures/ui/demo-status-view.json
```

- タブレットのブラウザから: http://127.0.0.1:8450
- Mac から: `ssh -L 8450:127.0.0.1:8450 rabbit@<tablet>` でつないでから、
  Mac のブラウザで http://127.0.0.1:8450

## 正直な限界

- 操作者の認証がありません。タブレットのループバックに届く人やプロセスなら
  誰でも、root としてネットワーク設定を書き換えられます。ループバック限定、
  Host ヘッダーの確認（DNS リバインディング対策）、変更操作ごとのトークンと
  Origin の確認、厳しい Content-Security-Policy は入れていますが、Zero Trust の
  最低基準（暗号学的な ID、最小権限）には届いていません。試作だけの例外です。
- サービスは root で動き、`/etc` を書くので `ProtectSystem=strict` にできません。
- ゲートウェイの 3 ユニットの起動手順は、元のユニットファイルの
  `ExecStart` 系の行を読んで機器名を差し替えたドロップインで上書きします。
  補助スクリプト `/usr/local/libexec/azazel-debian-gateway` の引数の扱いは
  実機で確かめていません。
- nftables の規則は自前の表（`inet azazel_gateway` と `ip azazel_gateway_nat`）
  に書き、前のファイルにあった表は読み込み時に消します。Edge 自身の規則には
  触れません。上流の IPv6 は無効にしています。
- ダッシュボードの読み取り（status、setup、資源）も root で動きます。
  画面は読むだけで、この経路からノードを変えることはしません。
- AI 助言はローカルモデルの文章で、内容は確かめられていません。Edge の判断にも
  Nexus の説明にも使いません。
