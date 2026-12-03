# First light — 8 GiB pilot 機で統合ループ I0〜I3 を実機で通す

ゲートウェイ構成は[ゲートウェイ通過通信の受入試験](hil-runbooks/gateway-transit.md)に従う。以下の初回通電前からの外部 capture と無送信判定は、専用受動センサーを選んだ試行で実施する。

## Gateway correction — implementation prerequisite (2026-12-03)

Owner direction in [#511](https://github.com/01rabbit/Azazel-Nexus/issues/511) supersedes the passive-only topology as the product target. The target is WAN → Edge gateway → protected wired LAN and WLAN AP, with downstream services. I0–I3 and all existing admission, identity, loss-withdrawal, audit and isolated-test requirements remain intact. The current passive-only rehearsal below remains executable and its safety gate remains mandatory **for that rehearsal**; it is not acceptance of the gateway target. Do not run the gateway campaign until an approved implementation and regression evidence exist. A passive-only run cannot close the gateway acceptance item. No live forwarding or AP activation is authorized by this document.

Gateway acceptance must independently demonstrate commissioned WAN/protected paths, legitimate client traffic through both wired and AP paths, internal service reachability, unauthorized crossing refusal, live path-loss withdrawal and I0–I3 evidence. A separate passive sensor is optional; HG-03/SO-10 apply when selected, and absence is not a pass. Existing independent capture remains test equipment. The pilot's planned additional device is one Linux AP-capable USB Wi-Fi adapter, subject to actual inventory and AP validation.


Status: **計画（target contract）。** pilot 機の上では、まだ何も実行していない。
この文書は、何をどの順で行い、どこで止めるかを定めるもので、どの手順も実行済みの
証拠にはならない。

追跡 issue: [#478](https://github.com/01rabbit/Azazel-Nexus/issues/478) ·
pilot 機: [deployment candidates](deployment-candidates.md) §1 の `8 GiB pilot target` ·
関連: [hardware gates](hardware-gates.md) · [HIL campaign](hil-campaign.md) ·
[実機受入手順](hardware-acceptance.md) · [integration loop](integration-loop.md) ·
[runtime bootstrap のふりかえり](runtime-bootstrap-retrospective-2026-10-16.md)

実機へ渡す候補の試験と独立した再演には[導入前の引き渡し](first-light-preparation.md)を使う。
当日の担当・実測値・証跡・進行判定は、試行ごとに [first light 実施票](first-light-worksheet.md) に記入する。

## 1. 何を「first light」と呼ぶか

pilot 機 1 台の上で、次の流れが製品の手順だけで一度通ることを指す。

導入 → commissioning → activation → Edge Core（observe-only）が実際の通信を見る →
取り込み → 説明 → `azazel-nexus status` と UI での表示 → 監査

これは [integration loop](integration-loop.md) の I0〜I3 に当たる。ソフトウェアとしては
実装済みで、コンテナと VM では通っているが、実機ではまだ一度も通っていない。

2026-12-02 のオーナー判断で、当面の開発はこの到達点に絞った。到達点に要らない
issue は `deferred-after-first-light` のラベルを付けて閉じてある。

範囲に入れないもの:

- Delay・Isolate・Redirect の執行（Azazel-Edge 側の実装を待つ）
- ローカルのモデルの admission（HG-05 の測定は行うが、admission はしない）
- 外部の Knowledge ノード、外部連携ブローカー
- Deception（Deception Lite と外部の AZ-06）。2026-12-02 にリポジトリから削除した。I4 と HG-06 も無くなった

範囲外にしたものは、捨てたのではない。first light の後の目標は、M.I.O. の助言（オンプレミスの
AI モデルを含む）、Knowledge、Edge、Deception が連動するループである。M.I.O. が助言することは
製品の前提である。旧い実装は撤去し、新しく設計し直す（[ADR-0015](adr/0015-after-first-light-linked-loop.md)）。

## 2. 進め方の規則

[runtime bootstrap のふりかえり](runtime-bootstrap-retrospective-2026-10-16.md) §4 の
Gate A〜D を、どの段階にも適用する。Gate D のスナップショット取得は VM リハーサルに適用する。

- 実行の前に、その段階で期待する結果を、製品のコードが実際に選ぶ部品に沿って書く。
- 実機で状態を変える前に、副作用のない確認を先に全部済ませる。
- 結果が書いておいた期待から外れたら、その場で止めて記録する。同じ作業の中でやり直さない。
- 途中で見つかったが first light に要らない問題は、新しい issue にして
  `deferred-after-first-light` を付ける。ここでは直さない。

## 3. 段階

| 段階 | 内容 | 合格の印 | issue |
| --- | --- | --- | --- |
| 0 受入検査 | §4 の項目を測って記録する | §4 の表が埋まり、§5 の分岐のどれに当たるかが決まっている | #478 |
| 1 導入 | Debian 13 / amd64、LUKS2、`nftables` を先に入れてから `packaging/install.sh`（旧 Deception Lite の残留検査に `nft` が要る。[ADR-0012](adr/0012-remove-deception.md)） | HG-01 の[手順](hil-runbooks/hg-01.md)の記録 | #115 |
| 2 preflight | `azazel-nexus hil-preflight` | `HIL_PREFLIGHT_READY` | #115 |
| 3 commissioning | operator が 2 つの有線 NIC の役割を確定する | HG-04 の[手順](hil-runbooks/hg-04.md)の記録（再起動の前後）と、§5 のドック取り外しの観測 | #115 |
| 4 起動時の activation | [TPM2 測定済み起動](commissioning-storage-at-boot.md#6-debian-13-measured-boot-for-first-light)で commissioning の証拠を解錠する | 承認された起動で予定した unit だけを付与し、負の起動と復旧を HG-08 の手順で確認する | #242 |
| 5 Edge Core | Azazel-Edge の packager で作った package を導入する | HG-07 の[手順](hil-runbooks/hg-07.md)の記録と `edge-baseline-ready` | #171 |
| 5a 送信 0 の安全ゲート | §3.1 の隔離試験。観測用 NIC から 1 フレームも出ないことを、pilot 機ではない別のホストで数える | §3.1 のすべての場面で、別ホストの数えたフレーム数が 0 | #17, #478 |
| 6 I0〜I3 | 隔離区画の中で、外から既知の通信を与える | alert → インシデント → 説明 → 表示 → 監査が、操作ログと `status` の出力で追える | #190 |
| 7 計測 | SO-01、HG-02、HG-05 | 各手順の記録 | #17, #115 |

**段階 0〜7 はすべて隔離区画で行う（§3.1）。** first light の中で、pilot 機を実際の
ネットワークにつなぐことはない。

段階 4 では、オーナーが選んだ TPM2 による測定済み起動を使う。専用の commissioning
マウントが使えない起動では、activation は何も付与しない。
[操作手順](commissioning-storage-at-boot.md#6-debian-13-measured-boot-for-first-light)に従って
PCR 測定を確認し、正負の起動と手動復旧を確認する。段階 0 で TPM 2.0 を使えないと分かった
ときは、§5 の前提 1 の分岐に従う。

### 3.1 送信 0 の安全ゲート（段階 5a）

観測用の NIC は、何も送信しないことが前提の部品である（SO-10、
[HG-03](hardware-gates.md#hg-03--an-observation-interface-transmits-nothing)）。この
前提は、実際のネットワークにつなぐ前に、隔離した試験区画で確かめる。確かめられて
いない観測用 NIC を実際のネットワークにつないではならない。
[観測用リンクの準備手順](hil-runbooks/observation-link-preparation.md)には、役割が未確定の
初回起動と、commissioning で観測役を確定した後の設定を定める。観測用 NIC だけに適用し、
NIC や driver の再認識後にも、IPv6 の無効化と IP アドレスがないことを確認してからリンクを上げる。

**隔離区画。** 観測用 NIC は、試験用のスイッチかタップにだけつなぐ。その先にあるのは、
フレームを数える capture ホストと、段階 6 で既知の通信を出す送信ホストだけで、
上流への接続は持たせない。管理用 NIC は operator の端末にだけつなぐ。無線 LAN は
使わない。

**数え方。** 観測用 NIC から出たフレームを、pilot 機ではない capture ホストで数える。
pilot 機自身のカウンタも記録するが、判定には使わない。送信しないはずの機械が報告する
数は、その機械が自分を採点したものにすぎない。capture は pilot 機の電源投入より前に
始める。ファームウェアと ME の段階を含めるためである。

**場面。** 次のすべてで、数えたフレームが 0 であること。

1. 電源投入から OS の起動完了まで（ファームウェアと ME の段階を含む）
2. commissioning から activation を経て、Edge Core が観測を始めるまで
3. ケーブルの抜き差し（リンクの断と復帰）
4. サスペンドと復帰
5. 観測用 NIC の driver の取り外しと再読み込み
6. SO-10 の 10 分間の負荷試験

**AMT の無効化は、この確認の代わりにならない。** 段階 0 で MEBx の AMT を無効にし、
その記録を残すが、ME が送信しないことは、この capture でしか示せない。

**止める条件。** 次のどれかに当たったら、そこで止めて記録する。段階 6 には進まず、
first light は不合格のままである。

- 1 フレームでも数えた
- capture が場面のどれかを取りこぼした（開始が遅れた、途中で止まった、取りこぼしを
  示すカウンタがある）
- 場面のどれかを実行できなかった

原因を調べて直したあとは、ゲートを最初の場面からやり直す。原因が ME で、観測用の
NIC を ME と共用していない方に替えれば済む場合も、commissioning（段階 3）から
やり直す。

**ゲートを通ったあとも**、実際のネットワークへの接続は first light の範囲外である。
つなぐかどうかは、ゲートの記録を見て、別にオーナーが判断する。

段階 7 の HG-05 で、ローカルのモデルが admit されない結果になっても、first light の
合否には関係しない。8 GiB class の測定結果として記録する。

## 4. 受入検査（段階 0）

pilot 機は中古の個体で、仕様はメーカーの公称値と出品情報によるものである。
Debian を入れる前に、次を測って記録する。製造番号、恒久 MAC、TPM の識別子、
資産番号は記録の本文に書かない（[inventory confidentiality](inventory-confidentiality.md)）。

| 項目 | 確かめること | 理由 |
| --- | --- | --- |
| ファームウェア | BIOS のバージョン、Secure Boot を有効にできるか、TPM 2.0 と VT-d が有効か。TPM 2.0 は Debian の Live 環境から `tpm2_getcap` で読めるか | バージョンが違えば別の entry になる（[support matrix](support-matrix.md) §5） |
| Intel AMT | MEBx で AMT を無効にし、無効にしたことを記録する。どの NIC が ME と共用かを調べる | ME は OS と独立に NIC から送信しうる。観測用の NIC に当たると、OS の設定と関係なく送信 0 の条件（SO-10/HG-03）が破れる。無効にしても送信 0 の証拠にはならず、確かめるのは §3.1 のゲートである |
| 使える RAM | Debian の Live 環境で `MemTotal` を読む | class は公称値ではなく、ファームウェアと内蔵 GPU の予約を引いた値で決まる |
| 有線 NIC | 2 つとも認識されるか、それぞれの driver と bus（キーボード部の NIC が内部で USB 接続か） | bus の種類は composite identity と、ドッキングを外したときの振る舞いを左右する |
| SSD | SMART の健全性、残り寿命 | 監査の保持と LUKS2 の前提 |
| バッテリー | 満充電からの実際の駆動時間 | 出品情報の値は測定ではない |
| 筐体 | 防水カバーとパッキンの状態 | 中古品は新品時の防塵・防滴性能を保っていない可能性がある |

## 5. 実測前の仮説と、結果による分岐

pilot 機について、まだ測っていない前提が 3 つある。どれもメーカーの公称値か、同じ
型の一般的な構成から置いた仮説であり、段階 0 か段階 3 の実測で確かめる。結果が
仮説と違ったときにどうするかを、先に決めておく。

**前提 1：TPM 2.0 が使える。** 公称値では TPM 2.0 を積んでいる。

| 段階 0 の結果 | 次にすること |
| --- | --- |
| ファームウェアで有効にでき、Live 環境から `tpm2_getcap` で読める | 段階 1 へ進む。段階 4 の前にインストール済み Debian の Secure Boot と PCR を確認する |
| 有効にできるが OS から読めない、またはファームウェアに項目がない | 段階 1〜3 は進めてよいが、段階 4 の前で止め、オーナーが次の経路を決める |
| TPM がない、または 1.2 しかない | 上と同じ。加えて、[deployment candidates](deployment-candidates.md) の行に記録する |

**前提 2：有線 NIC が 2 つあり、1 つはキーボード部にある。** キーボード部の NIC が
内部で USB 接続かどうかは分かっていない。

| 段階 0 の結果 | 次にすること |
| --- | --- |
| 2 つとも認識され、bus と driver が記録できた | 段階 1 へ進む |
| 1 つしか認識されない | 止める。management と observation を別の NIC に置けないので、この機械では first light を行えない。オーナーが判断する |
| ME と共用の NIC がどちらか分からない | 段階 3 で、ME と共用でないと確かめた方だけを observation の候補にする。どちらも確かめられないなら、段階 3 の前で止める |

**前提 3：キーボード部を外すと、その NIC のインタフェースが消え、該当する役割の能力が
`COMMISSIONING_REQUIRED` に戻る。** [commissioning](commissioning.md) §3 の照合規則
（一致が 0 件なら `COMMISSIONING_REQUIRED`）から予想した振る舞いで、実機ではまだ
観測していない。付け直したときに composite identity が元と一致するかどうかも
分かっていない。[ADR-0017](adr/0017-live-observation-withdrawal.md) で、外したことを
検出した boot の間は observation を再開しない。段階 3 で commissioning を済ませたあと、
外す、付け直す、を一度ずつ行い、そのたびに `azazel-nexus status` を記録する。

| 段階 3 の観測 | 次にすること |
| --- | --- |
| 外している間、その役割の能力が `COMMISSIONING_REQUIRED` になり、何も付与されない | 仮説どおり。付け直したあとの観測（下の 2 行）に進む |
| 付け直して composite identity がちょうど 1 件と一致する | 同じ boot では `COMMISSIONING_REQUIRED` のまま。ドッキングした状態で次の承認済み activation を行い、付与を確認してから段階 4 へ進む |
| 付け直して composite identity が一致しない、または曖昧である | `COMMISSIONING_REQUIRED` のまま。operator が commissioning を確定し直し、承認済み activation を行ってから段階 4 へ進む |
| 外している間も役割が残る、別の NIC に役割が移る、または付け直しただけで同じ boot に役割が戻る | 止める。fail-open の観測として新しい issue にし、first light はそこで止まる |

どの表でも、ここにない結果が出たときは止めて記録する。

運用中は次も守る。

- **役割は operator が commissioning で確定する。** この文書は、どちらの NIC を
  management と observation にするかを決めない。無線 LAN は `unassigned` のまま残す。
- **2 コア・TDP 4.5W・ファンレス。** 長時間の負荷では温度で性能が落ちうる。HG-05 と
  SO-01 の記録には、室温と測定時の電源状態（AC かバッテリーか）を添える。

## 6. 合格条件

- 段階 0〜6 を §2 の規則で、§3.1 の隔離区画の中で通した。
- 段階 5a の安全ゲートを通した。§3.1 のすべての場面で、pilot 機ではない capture
  ホストが数えた、観測用 NIC からのフレームが 0 だった記録がある。
- §5 の仮説それぞれについて、実測の結果と、どの分岐に当たったかを記録した。
- pilot 機の上で、外から与えた既知の通信が Edge Core の alert になり、インシデント
  として表示され、監査に残ったことを、操作ログと `azazel-nexus status` の出力で示した。
- 記録は実機の語彙で、CI・VM・コンテナの記録とは別の場所に残した。

これを満たしても、pilot 機は `hardware-verified` にならない。`hardware-verified` は
ゲートごとの記録で決まり、[support matrix](support-matrix.md) §6 の表に載るのも
その記録があるゲートについてだけである。
