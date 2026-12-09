# フィールドコンソール（試作）

試験用タブレット（the pilot tablet）の上で動かす、操作者向けの小さな画面です。
Nexus のパッケージの外、`tools/field_console/` に置いています。ネットワークの
設定を root で書き換えるため、観測・説明・表示だけを受け持つ Nexus の本体には
入れられないからです。判断と遮断は Edge だけが行い、この画面は Edge の判断を
変えません。

ハードウェアの上ではまだ動かしていません。以下は実装した内容の説明で、
実機で確かめた結果ではありません。

## 画面

左のメニューで二つの画面を切り替えます。見た目は Field COP（#523）の色と
アイコンを流用しています。

**連携ループ**は、上流 → Edge ゲートウェイ（観測）→ 取り込み → 説明 →
Knowledge Lite → M.I.O. 助言 → 監査 の順にノードを並べた図です。各ノードの
状態は次の場所から読み、読めなかった値は「不明」と出します。

- `systemctl show` の ActiveState と SubState（ゲートウェイ、取り込み、説明、
  Knowledge Lite、M.I.O.、監査、Ollama の各ユニット）
- `/opt/azazel-nexus/venv/bin/azazel-nexus status --json`
- Ollama の `/api/tags` と `/api/ps`（127.0.0.1:11434）
- `/var/lib/azazel/run/incident-explain-status/` の `recent.json` と `status.json`
- `/var/lib/azazel/field-console/advice/` の一番新しい JSON（M.I.O. の試作が書く助言）

ノードの間の線は、両端のユニットが active のときだけ緑の実線になります。
「動作中」は systemd がそう報告しているという意味で、機能が正しく働いている
ことまでは言っていません。Deception のノードは「設計段階（ADR-0023 提案）・未実装」
と表示するだけで、何も動かしません。10 秒ごとに読み直します。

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

## 起動と開き方

タブレット上で、リポジトリのチェックアウトから root で入れます。

```sh
sudo sh tools/field_console/install.sh
```

`/opt/azazel-field-console` に写し、`azazel-field-console.service` を有効にします。
待ち受けは 127.0.0.1:8450 だけです。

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
- AI 助言はローカルモデルの文章で、内容は確かめられていません。Edge の判断にも
  Nexus の説明にも使いません。
