# ゲートウェイ通過通信の受入試験

対象は Debian 13 amd64 上で WAN と保護側の有線 LAN・AP の間を転送する構成。上流役、保護側有線端末、AP クライアントを隔離した試験網に用意する。パイロット機の内蔵 LAN、ドック LAN、無線の役割は、インベントリと実ポートを照合して記入する。保護側 LAN を抜いた状態でも使える本体コンソールで、担当者が復旧できることを先に確認する。

正式実機試験では、隔離区画での作業に入る前に [First Light の開始条件](../first-light.md#正式実機試験の開始条件段階-0-の前)を確認する。

## オフライン導入と Edge の取得パッケージ

[Debian 13 のオフライン導入](../debian-live-install.md#offline-install-bundle)に沿って、固定した
amd64 の導入物を検証する。Debian の署名済みリポジトリメタデータと対応するパッケージの
ハッシュを取得元で照合し、固定した Debian イメージ、`iproute2`、`iw`、`nftables`、
`dnsmasq-base`、`hostapd`、`suricata`、`procps` と依存パッケージをオフライン媒体で搬入する。
無線 WAN を選ぶ場合は `wpasupplicant` も用意する。`packaging/install.sh --gateway` は
必要な Debian パッケージと実行ファイルの存在を検査する。

ゲートウェイ経路には Edge 0.2.2 の amd64 アーカイブ、manifest、発行元の分離署名が必要。検証済み媒体の 3 ファイルを `/opt/azazel/edge-core` に root 所有で配置し、同じアーカイブから実行ファイルと設定を展開する。[Edge パッケージ検証](../edge-package-verification.md)に従い、承認済み発行元の公開鍵を `/etc/azazel/edge-issuer/issuer.json` に配置する。activation 世代の発行前に配置と検証を済ませる。署名対象の manifest には `gateway_observation_v1` が含まれていることを確認する。起動を承認する世代は、ここで配置したアーカイブとコンポーネントを計測して発行する。ゲートウェイ単独と受動センサー併用は、同じ署名済み 0.2.1 の実行ファイル・コンポーネントを使う。
0.1.0 はゲートウェイを含まない従来の受動観測の再演で使う。0.2.0、0.2.1 または 0.2.2 で issuer floor を更新した
ホストに 0.1.0 へ戻す試行を組み込まない。

承認と撤回の境界は [ADR-0018](../adr/0018-gateway-observation.md) に記載する。

## オペレーターが署名するまで

1. 隔離した上流、有線端末、AP クライアントを用意し、本体コンソールから Debian にログインする。[固定した Edge の Debian ゲートウェイ手順](https://github.com/01rabbit/Azazel-Edge/blob/298cd0ce9fd26d85b0e07f46d30d4a46f52ee233/docs/hil-debian-gateway.md)で WAN と保護側の配線・役割を照合する。Nexus のゲートウェイ試行では保護 AP が必要なので、Edge の準備手順でも AP を選び、保護側のブリッジと AP を起動する。WAN からの管理接続を拒否できるまで、外部ネットワークには接続しない。
2. 導入済みの `azazel-nexus hil-preflight --gateway` を実行する。保護有線・保護 AP・WAN は別々の物理 NIC を選ぶ。`BLOCKED` の場合は、表示された項目を解決して再試行する。`READY` はこの時点の前提条件の確認を表す。
3. [コミッショニングの署名手順](commissioning-rehearsal.md)で `commission` に `--gateway` を付ける。役割を確認して draft に署名し、`proposal-export` の結果にも署名する。`proposal-review --check-current-hardware` で当該個体に照合する。秘密鍵はオペレーター端末に置く。
4. 次のスコープでゲートウェイ用の activation を設定する。作業者は開錠済みの導入ノードで世代を発行し、オペレーターはスコープ、世代、ダイジェスト、有効期間を照合し、自分の端末で承認に署名する。正式試行では次項の受領証照合を済ませてから署名済み承認を導入し、承認済みの起動で許可と稼働を確認する。

## ゲートウェイ用の activation と起動時の確認

`policy.json`、公開する世代、署名する承認の `units` に、次のゲートウェイ単独の
スコープを使う。併用時は受動 NIC を別役割として署名したうえで、
`azazel-edge-core.service` をソート順で追加する。ブートストラップ用の
`azazel-auditd.service` は通常の統合ループのスコープから外す。

```text
azazel-auditd-loop.service
azazel-edge-gateway.service
azazel-edge-intaked.service
azazel-edge-probed.service
azazel-incident-explaind.service
azazel-knowledge-lited.service
azazel-mio-entryd.service
```

[正規化したポリシーの配置](activation-rehearsal.md#5-activation-policy-assistant)と
[世代・承認を作成して導入する共通 CLI](activation-rehearsal.md#6-generation-request-signature-install-206-p3b)
を使用する。実機では上記スコープ、実測に対応する floors、正式な登録済み署名者と
当該試行の承認期間を用いる。参照先の VM の Variant A/B、試験鍵、固定 floor・承認値は
実機には引き継がない。正式試行では段階 0 前に[対象候補の監査完結と実機作業承認](../first-light-preparation.md#開始ゲートの確認)を確認しておく。

1. 実際の Edge 0.2.0 と取り出した全対象コンポーネントを配置・計測し、導入済み CLI の `generation-publish` → `request` → 署名目的 `activation` の順に進める。
2. 正式なゲートウェイ試行では、受動センサー併用時も、シリーズオーナーが段階 3 の構成と今回の世代を監査済みの配布候補に照合する。公開時の digest が署名済み承認の `generation_digest` と一致することを確認し、保護環境で同じ承認から `activation_context_digest` を計算する。オーナーはその候補と世代に対して [HG-07 の受領証](hg-07.md#accept-the-trial-for-the-nominated-first-light-candidate)を発行する。
3. 確認担当はオーナーの引き渡し経路から現在有効な SHA-256 を取得し、受領証の実ファイルと照合する。受領証に記された監査完結の参照、Edge のソース・アーカイブ・構成部品、世代と activation context を今回の証跡と照合し、[段階 4 の実施票](../first-light-worksheet.md#段階-4--起動時の-activation)に結果を記録する。引き渡しを確認できない場合、受領証が未発行・撤回済みの場合、提示された受領証が新しい受領証に置き換えられている場合、値が異なる場合は導入前で停止する。配布候補を変えた場合は開始ゲートに戻り、世代や構成を変えた場合はその内容で受領証を取り直す。
4. `install` の直前と、導入後の各承認済み起動の直前に、オーナーの引き渡し経路から有効な SHA-256 を再取得し、手順 3 で確認した値と受領証の実ファイルに照合する。変更・撤回があった場合や現在の値を確認できない場合は、導入や再起動を行わず保留する。新しい受領証が発行された場合は手順 3 の照合をやり直し、確認者と日時を実施票に追記してから進む。導入後に保留した場合は以下の手順で承認を取り下げる。
5. 導入直前の照合を通過したら `install` で署名済み承認を配置する。起動直前の照合を通過したら、[実機用の測定済み起動](../commissioning-storage-at-boot.md#6-debian-13-measured-boot-for-first-light)で許可を検証する。

- 起動時の controller 記録と `/run/azazel-activation/granted/` の marker を確認する。ゲートウェイ単独では `azazel-edge-core.service` の marker が発行されない。
- `azazel-gateway-observation-watch.service` と `azazel-edge-gateway-source.service` はゲートウェイ producer の依存サービス。ポリシーや承認に別々の許可単位として加えない。systemd で Watcher、取得元（`--gateway-source`）、producer（`azazel-edge-gateway.service`、`--gateway-core`）、intake、通常経路の監査 writer の稼働を確認し、`azazel-nexus status` の gateway gate・取得元・producer の行と照合する。
- マスク済みの導入から許可した boot では、許可と起動を別々に記録する。必要なら次の承認済み起動で稼働を確認し、手動 unmask や追加 pass で迂回しない。併用時は両経路を個別に照合する。

### 受領証の変更・撤回による保留

1. 確認担当はオーナーに連絡し、試行と合格判定を停止する。導入済み、または起動済みなら、本体コンソールから作業し、試験通信を止めて試験網を隔離したままにする。保留理由、確認時刻、旧受領証と確認できた新しい値の参照、導入・起動の有無を実施票に記録する。
2. 管理者は既存の[承認取り下げ手順](../operations.md#observe-baseline-activation-tooling-206-p3)に従う。保全した署名済み承認とログはアクセスを制限した証跡として扱い、導入先の `/etc/azazel/activation/approval.json` と `approval.sig` を両方取り除く。高水位や ledger は保全する。受領証の変更・撤回は作業上の停止条件であり、起動済みの unit は受領証の状態や承認ファイルの削除だけでは停止しない。稼働中は隔離を維持し、試行を停止したまま管理者が本体を停止する。拒否の確認が必要な場合は、承認ファイルがないことを確認したうえで隔離下の確認用起動を行い、controller の記録と marker で付与がないことを記録する。
3. 再開はオーナーの再承認と現在有効な受領証の照合を条件とする。取り下げた承認を戻さず、現行の高水位を超える新しい `--seq` で承認を作成・署名し、その承認の世代と activation context を照合する。候補が変わった場合は開始ゲートに戻る。

## 受入試験と証跡

| 段階 | 操作 | 保存する判定根拠 |
| --- | --- | --- |
| 配線と承認 | WAN、有線 LAN、AP の個体を対応付ける。保護側の有線 LAN を使わない構成では、ウィザードの確認に答えて「保護側 Ethernet なし」を署名する（[ADR-0026](../adr/0026-gateway-without-protected-ethernet.md)）。WAN と AP がどちらも Wi-Fi のときは別々の無線機にする。保護側だけを `br0` に収容し（有線なしなら AP だけ）、取得点を `br0` とする。署名には管理復旧方法も含める。 | 署名済み構成とインストール候補の参照。公開票にはハードウェアの識別子を書かない。 |
| 起動 | 正常構成で起動し、ゲートウェイの許可、Watcher、取得元、Edge producer の状態を読む。必要な NIC が欠けた状態でも起動して判定を比べる。保護側 Ethernet なしを署名した構成では、署名していない有線を `br0` に加えると許可が撤回されることも確かめる。 | 許可の発行または拒否理由。ゲートウェイだけを選んだとき、受動センサーの許可が発行されていないこと。保護側 Ethernet なしの構成では、`azazel-nexus status` の `protected Ethernet: none (signed)` と、UI のゲートウェイ観測カードの「保護側 Ethernet：なし（署名済み）」。 |
| 通過通信 | 有線と AP の両方からアドレス取得、内部サービス到達、上流役への承認済み通信を確認する。保護側 Ethernet なしを署名した構成では、有線の行は「適用外: 署名でなし」と記録し、AP だけで確認する。それぞれ識別できる無害な検知用通信を流す。WAN 側から管理サービスへの接続が拒否されることを確認する。 | 端末ごとに取得元、Edge 受信、I0〜I3、CLI・UI と永続監査の同一事象を照合する。 |
| 撤回と復旧 | 通信中に必要な NIC を抜く。別個体への交換、短時間の再接続、ブリッジの構成変更も別の試行で行う。 | 許可撤回時刻、取得プロセスの停止、古い許可で送った新しい入力の拒否。管理復旧を確認し、配線を戻し、次の起動で再照合した結果を記録する。 |
| 任意の受動センサー | 同時使用する構成では両方の許可を確認し、それぞれの経路を個別に外す。 | 影響を受けた経路だけが停止すること。HG-03／SO-10 は受動センサーを選んだ場合に実施する。非搭載時は「専用受動センサーを承認していないため適用外」と理由を記録する。 |

観測範囲は承認した取得点を通るパケットに限る。外部スイッチ内で完結する通信、AP 内で折り返す通信、暗号化されたアプリケーションの内容は、この試験の検知保証に含まれない。

VM 結果と実機結果は試行 ID を分ける。パイロット機のポートとドックの対応、USB Wi-Fi の AP モード、国内で使用できる無線設定、実端末の接続と抜去は実機試行に記入する。[親 Issue #511](https://github.com/01rabbit/Azazel-Nexus/issues/511)
