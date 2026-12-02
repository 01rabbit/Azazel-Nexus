# First light — 8 GiB pilot 機で統合ループ I0〜I3 を実機で通す

Status: **計画（target contract）。** pilot 機の上では、まだ何も実行していない。
この文書は、何をどの順で行い、どこで止めるかを定めるもので、どの手順も実行済みの
証拠にはならない。

追跡 issue: [#478](https://github.com/01rabbit/Azazel-Nexus/issues/478) ·
pilot 機: [deployment candidates](deployment-candidates.md) §1 の `8 GiB pilot target` ·
関連: [hardware gates](hardware-gates.md) · [HIL campaign](hil-campaign.md) ·
[実機受入手順](hardware-acceptance.md) · [integration loop](integration-loop.md) ·
[runtime bootstrap のふりかえり](runtime-bootstrap-retrospective-2026-10-16.md)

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

## 2. 進め方の規則

[runtime bootstrap のふりかえり](runtime-bootstrap-retrospective-2026-10-16.md) §4 の
Gate A〜D を、どの段階にも適用する。

- 実行の前に、その段階で期待する結果を、製品のコードが実際に選ぶ部品に沿って書く。
- 実機で状態を変える前に、副作用のない確認を先に全部済ませる。
- 実行の前にスナップショットかディスクの複製を取る。
- 結果が書いておいた期待から外れたら、その場で止めて記録する。同じ作業の中でやり直さない。
- 途中で見つかったが first light に要らない問題は、新しい issue にして
  `deferred-after-first-light` を付ける。ここでは直さない。

## 3. 段階

| 段階 | 内容 | 合格の印 | issue |
| --- | --- | --- | --- |
| 0 受入検査 | §4 の項目を測って記録する | §4 の表が埋まり、AMT の無効化が記録されている | #478 |
| 1 導入 | Debian 13 / amd64、LUKS2、`packaging/install.sh` | HG-01 の[手順](hil-runbooks/hg-01.md)の記録 | #115 |
| 2 preflight | `azazel-nexus hil-preflight` | `HIL_PREFLIGHT_READY` | #115 |
| 3 commissioning | operator が 2 つの有線 NIC の役割を確定する | HG-04 の[手順](hil-runbooks/hg-04.md)の記録（再起動の前後） | #115 |
| 4 起動時の activation | 暗号化された commissioning の証拠を、起動時に読む方法を決めて実装する | 実際の再起動のあとで activation の pass が付与する | #242 |
| 5 Edge Core | Azazel-Edge の packager で作った package を導入する | HG-07 の[手順](hil-runbooks/hg-07.md)の記録と `edge-baseline-ready` | #171 |
| 6 I0〜I3 | 外から既知の通信を与える | alert → インシデント → 説明 → 表示 → 監査が、操作ログと `status` の出力で追える | #190 |
| 7 計測 | SO-10/HG-03、SO-01、HG-02、HG-05 | 各手順の記録 | #17, #115 |

段階 4 は first light の経路上にある。起動時に暗号化された証拠を読めない限り、実際の
起動では activation が何も付与しない（#242）。pilot 機には TPM 2.0 があるので、
#242 の選択肢 1（測定済みの起動のときだけ TPM2 で開く）が取れる。どの選択肢に
するかはオーナー判断である。

段階 7 の HG-05 で、ローカルのモデルが admit されない結果になっても、first light の
合否には関係しない。8 GiB class の測定結果として記録する。

## 4. 受入検査（段階 0）

pilot 機は中古の個体で、仕様はメーカーの公称値と出品情報によるものである。
Debian を入れる前に、次を測って記録する。製造番号、恒久 MAC、TPM の識別子、
資産番号は記録の本文に書かない（[inventory confidentiality](inventory-confidentiality.md)）。

| 項目 | 確かめること | 理由 |
| --- | --- | --- |
| ファームウェア | BIOS の版、Secure Boot を有効にできるか、TPM 2.0 と VT-d が有効か | 版が違えば別の entry になる（[support matrix](support-matrix.md) §5） |
| Intel AMT | MEBx で AMT を無効にし、無効にしたことを記録する。どの NIC が ME と共用かを調べる | ME は OS と独立に NIC から送信しうる。観測用の NIC に当たると、OS の設定と関係なく送信 0 の条件（SO-10/HG-03）が破れる |
| 使える RAM | Debian の Live 環境で `MemTotal` を読む | class は公称値ではなく、ファームウェアと内蔵 GPU の予約を引いた値で決まる |
| 有線 NIC | 2 つとも認識されるか、それぞれの driver と bus（キーボード部の NIC が内部で USB 接続か） | bus の種類は composite identity と、ドッキングを外したときの振る舞いを左右する |
| SSD | SMART の健全性、残り寿命 | 監査の保持と LUKS2 の前提 |
| バッテリー | 満充電からの実際の駆動時間 | 出品情報の値は測定ではない |
| 筐体 | 防水カバーとパッキンの状態 | 中古品は新品時の防塵・防滴性能を保っていない可能性がある |

## 5. 運用上の前提

- **ドッキングしたまま使う。** 有線 NIC の 1 つはキーボード部にある。外すと
  インタフェースが消え、その NIC の composite identity が変わって
  `COMMISSIONING_REQUIRED` に戻る。
- **役割は operator が commissioning で確定する。** この文書は、どちらの NIC を
  management と observation にするかを決めない。AMT の共用の有無（§4）は、
  operator が判断する材料の一つである。無線 LAN は `unassigned` のまま残す。
- **2 コア・TDP 4.5W・ファンレス。** 長時間の負荷では温度で性能が落ちうる。HG-05 と
  SO-01 の記録には、室温と測定時の電源状態（AC かバッテリーか）を添える。

## 6. 合格条件

- 段階 0〜6 を §2 の規則で通した。
- pilot 機の上で、外から与えた既知の通信が Edge Core の alert になり、インシデント
  として表示され、監査に残ったことを、操作ログと `azazel-nexus status` の出力で示した。
- 記録は実機の語彙で、CI・VM・コンテナの記録とは別の場所に残した。

これを満たしても、pilot 機は `hardware-verified` にならない。`hardware-verified` は
ゲートごとの記録で決まり、[support matrix](support-matrix.md) §6 の表に載るのも
その記録があるゲートについてだけである。
