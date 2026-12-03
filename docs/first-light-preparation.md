# Pilot 導入前の引き渡し

ゲートウェイ構成は[ゲートウェイ通過通信の受入試験](hil-runbooks/gateway-transit.md)に従う。以下の初回通電前からの外部 capture と無送信判定は、専用受動センサーを選んだ試行で実施する。

[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478) の実機担当者へ渡す前に、準備担当者と独立した再演担当者がこの表を使う。試行ごとに作業用の写しを作り、候補の SHA、各行の結果、証跡の参照、未解決の理由を記入する。初期値はすべて未実行。実機担当者が当日に記入する[実施票](first-light-worksheet.md)は空のまま引き渡す。

| 導入候補と実行場所 | 記入する値 |
| --- | --- |
| 製品 | Nexus・Edge・Knowledge のソース参照、各コミット、実際に渡すファイル名と SHA-256、Debian 13 amd64 イメージとオフライン導入に必要なパッケージの参照 |
| ソフトウェア試験 | 候補 SHA の CI run、必須チェックの登録確認、arm64 試験の runner・suite lock の参照・イメージ digest・終了コード・ログの SHA-256 |
| VM | Debian 13 amd64、UEFI、仮想 TPM、選択した構成の仮想 NIC（ゲートウェイは WAN・保護有線・保護 AP）、上流接続のない試験区画、外部 capture 点、復旧可能なスナップショットの参照 |
| 引き渡し | 手順のコミット、再演担当、結果の保管先、再演日時、実機で初めて確認する項目 |

## 段階別に何を再演するか

| 段階 | 候補を引き渡す前に確認すること | pilot で採る結果 |
| --- | --- | --- |
| 0 受入 | [受入検査](first-light.md#4-受入検査段階-0)の項目、停止分岐、復旧コンソール、個体識別子を含めない記録方法を別担当者がたどれる。 | 筐体・バッテリー・SSD・実効 RAM、BIOS・TPM・AMT、実 NIC と ME の共有関係。 |
| 1 導入 | 空の VM に[導入物](debian-live-install.md)をオフライン導入。中断後の復旧、再実行、再起動前後の masked・inactive を確認。 | 実機の HG-01 記録。 |
| 2 preflight | 製品 CLI で不足コードと該当する前提を照合する。仮想化による取得拒否は理由を保存する。 | 実機での HIL_PREFLIGHT_READY。 |
| 3 commissioning | 管理用と観測用を明示して署名済み記録を作る。切断、再接続、別 NIC への入替と再起動で、役割が推測で移らないことを確認。 | 実ドック着脱と恒久的な機器同一性を用いた HG-04。 |
| 4 activation | [起動リハーサル](hil-runbooks/activation-rehearsal.md)を行う。正規の再起動での付与、起動内容変更・TPM 欠落・マウント失敗・証拠破損時の拒否、運用者による復旧後の再起動を記録。 | pilot の起動計測値に結び付いた解錠、署名・現在の inventory を経た付与。 |
| 5、5a Edge・capture | 導入候補の Edge パッケージを使い、observe-only と edge-baseline-ready を確認。外部観測点が既知のフレームを正しい方向で数えること、欠落時に合格扱いしないことを予行する。 | HG-07 と、初回電源投入前から始める独立 capture。全6場面の完全な記録と送信0。 |
| 6 I0〜I3 | [統合ループ](hil-runbooks/integration-loop-rehearsal.md)の通常 activation 経路で既知の試験通信を1件観測し、Edge alert、incident、説明、status、UI、永続化した audit を同一事象に対応付ける。 | 実 NIC に与えた既知の通信で同じ経路を通す。 |
| 7 計測 | [SO-01](service-objectives.md)、[HG-02](hil-runbooks/hg-02.md)、[HG-05](core-reserve-measurement.md)の時刻、拒否、採取、集計の操作を予行。欠測・未完了・digest 不一致と仮想化拒否を識別する。 | cold boot 連続10回、実機上の権限拒否、8 GiB class の Core reserve。 |

## 引き渡しの判定

- 製品候補を変えたら、変わった部品、利用する段階、再試験の結果を候補 SHA にひも付ける。arm64 の[正式試験](../tests/real_process/README.md)には clean checkout と固定 wheel を使う。
- 新しい VM で、別担当者が導入物と記載手順だけを使い導入から監査まで再演する。口頭の補足、手動 unmask、手作りの lease、外部からの追加ダウンロードが必要だった箇所を記録し、手順または製品を修正して再演する。
- VM の結果は rehearsal として保管する。物理機専用の取得拒否を回避したり、VM の記録に実機用の署名を付けたりしない。[VM の記録と鍵の扱い](hil-runbooks/vm-rehearsal.md)
- 必須チェックの未設定、runner・suite lock の不足、再演待ち、未レビューの修正は準備担当の残件。これらが解消し、未実測が表の pilot 欄だけになったら実機担当者に引き渡す。
