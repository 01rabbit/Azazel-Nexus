# Azazel lure（試作）

ゲートウェイの AP 側（br0、既定 172.16.0.254）で、二つの偽の入口を開けて待ち受けます。

- 2323/tcp：telnet 風のログイン。`login:` と `Password:` を出し、何を入れても
  `Login incorrect` を返して切ります。
- 8081/tcp：ルーター管理画面風のログインページ。GET には 200 でページを返し、
  POST には 401 を返します。

どちらもコマンドを実行せず、ほかへ中継せず、ファイアウォールに触れず、誰も遮断しません。
判断と遮断は Edge だけが行います。lure は、つながってきた事実を記録するだけです。

## 記録すること

接続ごとに 1 行の JSON を `/var/lib/azazel/lure/events.jsonl` に追記します
（`azazel-lure/event/v1`、0640、書くたびに fsync）。5 MiB を超えたら
`events.jsonl.1` に移し、一つだけ残します。

- 時刻（UTC）、サービス（telnet / http）、送信元のアドレスとポート、宛先ポート
- 受け取ったバイト数、接続していた時間、終わり方
  （closed / timeout / rate_limited / oversize）
- 入力されたユーザー名（表示できる ASCII 以外は `\xNN` に置き換え、64 文字まで）
- HTTP なら、メソッド、パス、User-Agent（同じく置き換え、200 文字まで）

## 記録しないこと

- **パスワードそのもの**。残すのは長さだけです。
- 受け取ったデータの本体。

## 上限

一つの接続は 10 秒、読むのは 4 KiB まで。同時に 32 接続まで。同じ送信元からは
1 分に 20 接続まで受け、超えた分は何も返さずに切って `rate_limited` と記録します。

## 届くようにするには（別の変更）

ゲートウェイの `inet azazel_gateway` の input は既定で破棄なので、このままでは
2323 と 8081 への接続は lure に届きません。br0 で二つのポートを開けるのは
ゲートウェイのファイアウォールの変更で、オーナーの承認を得て別に行います。
lure の導入はファイアウォールを変えません。

## 動かし方

    install -m 0644 lure.py README.md /opt/azazel-lure/
    install -m 0644 azazel-lure.service /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now azazel-lure

集計は `python3 -I /opt/azazel-lure/lure.py --summary` で JSON を出します
（`azazel-lure/summary/v1`）。画面はこの集計を読み取るだけです。
