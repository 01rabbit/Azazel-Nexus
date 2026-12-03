# First light 実施票（8 GiB pilot）

ゲートウェイ構成は[ゲートウェイ通過通信の受入試験](hil-runbooks/gateway-transit.md)に従う。以下の初回通電前からの外部 capture と無送信判定は、専用受動センサーを選んだ試行で実施する。

実機担当者は試行ごとにこの空票をアクセス制限された HIL 保管先へ複製する。合否の基準は [first light 計画](first-light.md) §2〜6。実測値、操作ログ、capture、署名済み証跡は保管先の試行にまとめる。公開文書・PR・記入票には製造番号、恒久 MAC、TPM の識別子、資産番号を転記しない。[棚卸し情報の取り扱い](inventory-confidentiality.md)

| 試行の記入欄 | 記入値 |
| --- | --- |
| 試行 ID・日時・時刻帯 | |
| Nexus と Edge のバージョン／パッケージの参照 | |
| 実機担当・オペレーター・外部 capture 担当・証跡確認担当・オーナー | |
| HIL 保管先の試行参照 | |

**最初の電源投入前**に、観測側を上流接続のない隔離区画へ、管理側をオペレーター端末へ接続する。外部 capture 担当は、観測候補の送信を測れる位置と方向を確認し、記録を開始する。段階5aには、この時点から各場面を覆う capture の参照を記入する。途中で観測ポートを変更した場合、そのポートについて以前の測定を流用しない。

各段階の記録に「今回の期待結果・停止条件の差分 ＿＿＿＿」を添える。各段階の操作前に、担当者がこの試行で期待する結果と停止条件を確認し、機材・方式による差分を記入する。状態を変える前に読み取りだけでできる確認を済ませる。期待と異なる結果が出たら、その場で時刻・観測・証跡・停止理由を記録する。是正後の再試行には新しい試行 ID を割り当てる。

## 段階 0 — 導入前の受入検査

担当は実機の運用者。継続可否の判断が必要な場合はオーナーが担当する（[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)）。

**開始条件と手順。** オーナーが承認した pilot 機と Debian Live 環境を隔離区画に用意する。役割を割り当てる前の起動は[観測用リンクの準備手順](hil-runbooks/observation-link-preparation.md#before-roles-are-known)に従う。導入前に読み取りで済む確認を先に実施し、AMT の無効化など状態を変える操作の前に共通の実行前確認と復旧準備を済ませる。測定値と分岐を記録し、製造番号・恒久 MAC・TPM 識別子・資産番号を採取ログや記入欄に転記しない。[first-light §4–5](first-light.md#4-受入検査段階-0) · [インベントリの機密性](inventory-confidentiality.md)

| 項目 | 確認内容 | 観測・結果（記入欄） |
| --- | --- | --- |
| ファームウェア | BIOS のバージョン、Secure Boot を有効にできるか、TPM 2.0 と VT-d の有効状態。Debian Live の `tpm2_getcap` で TPM 2.0 を読めるか | |
| Intel AMT | MEBx で AMT を無効にして状態を確認し、どの有線 NIC が ME と共用かを記録する | |
| ファームウェアのネットワーク機能 | 観測候補のポートについて、UEFI ネットワークスタック、IPv4／IPv6 の PXE または HTTP Boot、ネットワークへの起動フォールバックの設定を確認する。項目なし・ポート単位の指定不可も記録する | |
| RAM | Debian Live の `MemTotal` を単位とともに記録する | |
| 有線 NIC | 認識数と各 NIC の driver・bus を確認する。キーボード部の接続が内部 USB かを記録する | |
| SSD | SMART の健全性と残り寿命を確認する | |
| バッテリー | 満充電からの実駆動時間を記録する | |
| 筐体 | 防水カバーとパッキンの状態を確認する | |

**期待結果と分岐。** 全項目に実測値または確認結果が入り、次に進める段階が決まる。

- TPM 2.0 を有効にでき、Live から読める場合は [#242](https://github.com/01rabbit/Azazel-Nexus/issues/242) に従って段階 4 の測定を行う。Live から読めない場合、設定項目がない場合、または TPM がないか 1.2 の場合は段階 4 の前で止め、オーナー判断を記録する。TPM なし・1.2 の結果は [deployment candidates](deployment-candidates.md) の該当行にも記録する。段階 1〜3 の継続は各段階の開始条件による。
- 有線 NIC を 2 つ認識し、両方の bus と driver を記録できれば段階 1 に進める。1 つしか認識しなければ停止し、オーナー判断を待つ。ME との共用先が不明なら、非共用を確認できた NIC だけを段階 3 の observation 候補にする。どちらも確認できなければ段階 3 の前で止める。
- AMT の無効化を記録したうえで、送信 0 は段階 5a の独立 capture で判定する。規定外の結果が出た場合は停止して記録する。

| 証跡の参照 | §5 の該当分岐 | 判定・次に進める段階 | 停止理由・判断者 |
| --- | --- | --- | --- |
| | | | |

## 段階 1 — Debian と Nexus の導入（HG-01）

担当は導入を実施する運用者（[#115](https://github.com/01rabbit/Azazel-Nexus/issues/115)）。独立 capture の担当と復旧コンソールを実行前に確認する。

**開始条件と手順。** 段階 0 の継続判断、承認済みのクリーンなイメージと検証済みの導入資材、activation grant がないことを確認する。隔離区画で接続済みの全リンクの独立 capture を導入前に開始し、無線の隔離と観測も確認する。Debian 13 / amd64、LUKS2、`nftables` を先に用意し、文書に従って `packaging/install.sh` を実行する。インストーラーの終了状態、イメージ・コミット・systemd のバージョンを記録する。製品が管理する全 unit を対象に `az-hil-capture hg-01` で記録し、activation を発行せずに再起動して再取得する。通常 preset の確認は別途承認された手順に従う。[導入手順](debian-live-install.md#preconditions-and-invocation) · [HG-01](hil-runbooks/hg-01.md)

**期待結果と停止条件。** activation controller を所定の例外として、operational unit は導入直後・再起動後とも masked、inactive であり、通常 preset で有効化・起動しない。capture は導入・再起動をカバーし、operational unit による通信がない。想定外に active または unmasked の unit があれば停止して失敗を記録する。capture の欠落・取りこぼしがあれば送信の判定を保留して進めない。仮想化を理由とする取得拒否も停止とする。取得結果と capture の健全性を HG-01 記録に含め、署名・検証は runbook に従う。

| 終了状態・unit の観測 | capture の範囲・健全性 | HG-01 証跡の参照 | 判定・停止理由 |
| --- | --- | --- | --- |
| | | | |

## 段階 2 — HIL preflight

担当は pilot 機の運用者（[#115](https://github.com/01rabbit/Azazel-Nexus/issues/115)）。

**開始条件と手順。** 段階 1 の結果と、LUKS 上の commissioning 保存先、保護キー、運用者の確認事項を [HIL preflight 手順](hil-preflight.md) に沿って確認する。導入済みの製品で引数なしの `azazel-nexus hil-preflight` を実行する。機器の識別子をコマンドラインや記録に含めない。

**期待結果と停止条件。** `HIL_PREFLIGHT_READY` を得たら段階 3 に進める。 `HIL_PREFLIGHT_BLOCKED` なら、不足を示すコードだけを記録して停止する。段階 0 の判定は preflight の結果を上書きしない。現行 preflight はカーネルの TPM デバイスを検査するため、TPM が見えず `A-8` で拒否された場合は停止する。LUKS または保護キーの前提不成立でも `A-7` と `A-8` が返り得る。preflight の TPM 検査は機器の存在確認であり、段階 0 の TPM 2.0 読み取り結果も別途記録する。

| 出力・不足コード | 証跡の参照 | 判定・停止理由 |
| --- | --- | --- |
| | | |

## 段階 3 — commissioning とドックの着脱（HG-04）

担当は役割を確定する運用者（[#115](https://github.com/01rabbit/Azazel-Nexus/issues/115)）。

**開始条件と手順。** 段階 2 の `HIL_PREFLIGHT_READY`、ME と共用していない observation 候補、暗号化された commissioning 保存先と保護キー、運用者の承認要件を確認する。 `az-hil-capture hg-04` で `IFLA_PERM_ADDRESS` による恒久アドレスの取得可否を記録する。導入済みの `azazel-nexus commission` と製品の bootstrap 経路で署名済みレコードの確定まで進める。運用者が 2 つの有線 NIC を management と observation に明示的に割り当て、未使用のインタフェースを確認し、無線 LAN は `unassigned` とする。承認済み手順で再起動して同一物理ポートへの照合を確認し、着脱前、ドックを外した後、再装着後の `azazel-nexus status` を記録する。[commissioning](commissioning.md) · [HG-04](hil-runbooks/hg-04.md) · [first-light §5](first-light.md#5-実測前の仮説と結果による分岐)

**期待結果と停止条件。** 恒久アドレスが読めない場合や候補が曖昧な場合は役割付与を拒否する。役割の推測、手編集、手動 unmask、署名なしの昇格が必要になったら停止する。再起動後も composite identity は同じ物理ポートに対応する。改名が起きなかった場合は、改名をまたぐ照合を未確認とする。HG-04 の前後の取得結果を匿名化し、署名・検証は runbook に従う。

| ドックの場面 | 期待結果・分岐 | 観測・証跡の参照 |
| --- | --- | --- |
| 外している間 | 該当役割が `COMMISSIONING_REQUIRED` となり、何も付与されない | |
| 再装着後に composite identity が一意に一致 | 役割が戻る。記録し、運用はドッキングした状態で段階 4 へ進む | |
| 再装着後に composite identity が一致しない | `COMMISSIONING_REQUIRED` を維持する。ドッキングした状態で operator が役割を再確定し、照合結果を記録して段階 4 へ進む | |
| 上記以外 | 外しても役割が残る、別の NIC に移る、不一致なのに戻る、または未定義の結果が出た場合は停止する。役割の誤付与は issue に記録する | |

| 再起動前後の観測・改名の有無 | HG-04 証跡の参照 | §5 の該当分岐・判定 | 停止理由 |
| --- | --- | --- | --- |
| | | | |

## 段階 4 — 起動時の activation

- 担当（解錠する operator／記録者）＿＿＿＿
- 開始条件：段階 3 の commissioning 記録、段階 0 の TPM 2.0 確認、導入済み Debian の Secure Boot と PCR 測定を確認する。
- [TPM2 の登録・復旧手順](commissioning-storage-at-boot.md#6-debian-13-measured-boot-for-first-light)の版・承認の参照先 ＿＿＿＿
- 実機再起動の参照 ID・時刻 ＿＿＿＿／マウントと解錠の結果 ＿＿＿＿
- activation の結果（`authenticated_commissioning`、`inventory_binding`、付与された unit、未付与理由）＿＿＿＿／ledger・操作ログの参照先 ＿＿＿＿
- 各試行の期待結果を実行前に記録する。負の試行は別の起動で行い、拒否の観測が終わるまで手動解錠しない。壊した証拠を使う試行では、元の暗号化された証拠を保全する。

| 起動試行 | 期待結果 | 実測・ledger 参照 | 判定 |
| --- | --- | --- | --- |
| 承認された起動 | TPM2 が入力を求めずに解錠する。controller が証拠と現在の inventory を検証し、予定した unit だけを付与する | | |
| 測定対象が変わった起動・TPM なし | 自動解錠を拒否し、controller が再マスク・拒否を記録する。付与はゼロ | | |
| 専用マウント失敗・証拠破損 | いずれも controller が拒否を記録する。付与はゼロ | | |
| 承認済みの復旧・更新後の再起動 | 安全なコンソールで手動復旧しても同じ起動では付与しない。再登録後、承認された次の起動で自動解錠する | | |

- 判定（合格／不合格／未実施）＿＿＿＿／確認者 ＿＿＿＿

[HG-08](hardware-gates.md#hg-08--commissioning-storage-unlocks-only-on-approved-boot) · [起動時 activation の VM リハーサル](hil-runbooks/activation-rehearsal.md) · [#242](https://github.com/01rabbit/Azazel-Nexus/issues/242)

## 段階 5 — Edge Core

- 担当（導入／記録）＿＿＿＿／開始条件：段階 4 合格、隔離区画で observe-only のまま実施。
- Azazel-Edge packager で作ったパッケージの参照先、版・digest ＿＿＿＿
- パッケージ導入、HG-07 の観測結果、`edge-baseline-ready` の値と時刻 ＿＿＿＿
- 終了条件：HG-07 の手順に沿って observe-only を検証し、その記録を保全して、`edge-baseline-ready` を確認する。
- 記録または証跡の参照先 ＿＿＿＿／判定（合格／不合格／未実施）＿＿＿＿／確認者 ＿＿＿＿

[HG-07 手順](hil-runbooks/hg-07.md)

## 段階 5a — 観測用 NIC の送信 0

- 担当（pilot 操作／別 capture ホストの観測）＿＿＿＿
- 開始条件：隔離区画の配線と上流未接続、観測用 NIC の割当、別 capture ホストを確認する。場面 1 を観測するため、pilot の電源投入前に capture を開始する。
- 配線図の参照先 ＿＿＿＿／capture ホストと観測用 NIC の匿名参照 ＿＿＿＿／capture 開始時刻 ＿＿＿＿
- 各場面で、別 capture ホストが数えた pilot の観測用 NIC の送信フレーム数と capture の完全性を記録する。pilot 自身のカウンターは参考値として添付できる。
- 観測前に、隔離区画のテスト送信機を pilot の代わりに同じ観測経路に接続し、既知のテストフレームで capture と送信方向の判別を確認する。逆方向のフレームも見える構成では、両方向のフレームが混同されないことを確認する。pilot を接続して試験を開始する前にテスト送信機を外す。測定終了後にも同じ経路で確認し、確認用フレームは測定区間の外で記録する。確認時刻・観測方向・送信数と検出数・証跡参照 ＿＿＿＿
- capture ごとに、記録プロセスの開始・終了、capture 側のドロップ数、使用する場合は TAP やミラーポートの欠落を判定する情報を確認する。確認用フレームの欠落、方向不明、中断、ドロップを観測した場合や必要な情報が欠ける場合は、当該 capture を不完全とする。生の capture は保護領域に置き、ここには匿名参照のみ記入する。

| 場面 | 開始・終了時刻 | 別ホストが観測した pilot 発フレーム数 | capture の完全性と証跡参照 | 判定 |
| --- | --- | --- | --- | --- |
| 電源投入から OS 起動完了まで（ファームウェアと ME を含む） |  |  |  |  |
| commissioning から activation を経て、Edge Core が観測を始めるまで |  |  |  |  |
| 観測用 NIC のケーブルの抜き差し（リンク断と復帰） |  |  |  |  |
| サスペンドと復帰 |  |  |  |  |
| 観測用 NIC の driver の取り外しと再読み込み |  |  |  |  |
| SO-10 の 10 分間の負荷試験 |  |  |  |  |

- 終了条件：全 6 場面の capture が完全で、どの場面も 0 フレーム。1 フレーム以上、capture 欠落、未実施のいずれかがあれば停止して記録し、段階 6 には進まない。原因を直したあとの再試験は場面 1 から行う。観測役の NIC を変更する場合は段階 3 からやり直す。
- OS 起動前に送信を観測したら、時刻・方向・フレーム分類と対応する起動記録を保全する。オーナーと対応を決め、機種が対応していれば観測ポートの UEFI ネットワーク起動とフォールバックの無効化を検討する。変更後は新しい試行で、観測ポートを接続したまま、同じ経路の確認用フレームで capture を検証し、対象プロトコルを除外せず全 6 場面を再測定する。
- 総合判定（合格／不合格／未実施）＿＿＿＿／確認者 ＿＿＿＿／停止時の記録参照 ＿＿＿＿

[First light §3.1](first-light.md#31-送信-0-の安全ゲート段階-5a) · [SO-10 実機試験](service-objectives.md#so-10-field-exercise--hardware-only)

## 段階 6 — I0〜I3

- 担当（Edge／送信ホスト／観測・記録）＿＿＿＿／開始条件：段階 5a 合格、隔離区画の配線を確認。
- 試験通信の種類と試験 ID、開始・終了時刻 ＿＿＿＿
- I0 Edge Core の稼働・観測の記録 ＿＿＿＿
- I1 受け取った alert と対応するインシデントの参照 ＿＿＿＿
- I2 モデル不要のインシデント説明とその参照 ＿＿＿＿
- I3 UI 表示・`status` の出力と対応する監査記録の参照 ＿＿＿＿
- 終了条件：段階0〜5aの記録がそろい、一連の alert → インシデント → 説明 → 表示 → 監査を操作ログと `status` から追跡できる。監査記録が欠けるなど同じ事象に対応付けられなければ、欠落箇所を記録し、段階6で停止する。
- 操作ログの参照先 ＿＿＿＿／判定（合格／不合格／未実施）＿＿＿＿／確認者 ＿＿＿＿

[統合ループ I0〜I3](integration-loop.md#2-the-loop-by-phase) · [統合ループのリハーサル手順](hil-runbooks/integration-loop-rehearsal.md)

## 段階 7 — SO-01、HG-02、HG-05

- 担当（計測／証跡確認）＿＿＿＿／開始条件：段階 6 合格、実機で各手順の前提を確認。
- SO-01 と HG-05 の室温・電源状態（AC／バッテリー）＿＿＿＿。条件が試行ごとに異なる場合は各試行の記録に添える。

| 項目 | 記録する結果 | 結果と証跡参照 | 判定 |
| --- | --- | --- | --- |
| [SO-01](service-objectives.md#so-01-field-exercise--hardware-only) | 実機の連続 10 回の cold boot。各回の解錠完了から probe 決定と監査の永続化までの時間、最大値、未完了の試行。全試行が 120 秒以内か確認する。 |  |  |
| [HG-02](hil-runbooks/hg-02.md) | 実機の権限境界の観測と、各拒否試験の結果。 |  |  |
| [HG-05](core-reserve-measurement.md#5-the-procedure) | 8 GiB class の負荷条件、異なる boot で採取した 3 回以上の attested run、各 run の最大値とその最大値、campaign の検証結果。 |  |  |

- 終了条件：各手順の結果と参照先を記録し、失敗・未完了の試行を含めて保全する。HG-05 の測定結果は 8 GiB class の記録に使う。
- 総合判定（合格／不合格／未実施）＿＿＿＿／確認者 ＿＿＿＿／停止時の記録参照 ＿＿＿＿

[HIL 証跡の保全と検証](hil-evidence-records.md)

| 試行のまとめ | 判定・根拠となる証跡 | 確認者・日時 |
| --- | --- | --- |
| First light（段階0〜6、段階5aの6場面を含む） | | |
| 段階7の個別測定・未完了項目 | | |

個別ゲートの実機検証状態は [hardware gates](hardware-gates.md) の基準で記録する。実ネットワークへの接続は別のオーナー判断を要する。
