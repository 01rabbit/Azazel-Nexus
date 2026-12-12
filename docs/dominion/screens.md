# DOMINION — screens and data sources (#523 UI-01)

Status: **implemented** ([ADR-0019](../adr/0019-dominion-operator-console.md)).
See [design.md](design.md) for tokens and components.

Every field below already exists in `azazel-nexus/ui-model/1` (built by
`src/azazel_nexus/ui_model.py` from `status-view/4`). The console adds no
endpoint, read leaf, polling or projection. Freshness is the field's own:
"snapshot" means the writer's `source.written_at` / `observed_at` and the read
model's `freshness`; "evaluated" means `as_of` (when `status` ran). The page
never ages a value by its own fetch time.

## Navigation

| # | Screen (tab id) | Question it answers | Shipped screens it absorbs |
| --- | --- | --- | --- |
| 1 | ダッシュボード (`integrated`) | What is the state of the mission's support, and what do I do next? | 概況 |
| 2 | SOC（セキュリティ運用） (`soc`) | What has happened, what would Edge do, what was executed, what does the evidence say? | インシデント, Knowledge, parts of 専門情報 |
| 3 | NOC（ネットワーク運用） (`noc`) | What did the passive observation see of paths, links and configuration? | NOC, parts of 専門情報 |
| 4 | 連携ループ (`loop`) | Is each part of the loop (Edge, intake, explainer, Knowledge Lite, M.I.O., audit) running, and what came through it lately? | new on 2026-12-12, from the field console |
| 5 | 持続（作戦の持続） (`sustainment`) | What resources and capabilities remain, and what is not measured? | parts of 専門情報 and セットアップ・復旧 |
| 6 | 復旧（証拠と引継ぎ） (`recovery`) | What is broken, which approved procedure applies, how is evidence handed off? | セットアップ・復旧, parts of 専門情報 |

Names and order since 2026-12-12 follow the field console (owner's decision);
the `READ-ONLY` badge in the top bar is gone, so the wireframes below that still
show it are out of date on that point. See
[operator-ui.md](../operator-ui.md#aligned-with-the-field-consoles-display-2026-12-12).

SOC and NOC are adjacent and equal in the rail and in the integrated screen's
digest row. Neither is a sub-view.

## Wireframes

Wide layout (≥ 62 rem). Below 62 rem the rail becomes a wrapping top bar and
every multi-column row stacks; below 44 rem the situation map stacks
vertically.

### 1. INTEGRATED

```
┌ rail ───────┐┌ READ-ONLY · origin / fixture banner ─────────────── last fetch ┐
│ AZAZEL-NEXUS││ INTEGRATED 統合状況                                            │
│ ▣ INTEGRATED││ ┌Q1 通信は維持されているか┐┌Q2 何が起きているか┐┌Q3 Edge┐┌Q4 次┐   │
│             ││ │ ◆ path_observed        ││ ▲ open_incidents  ││ ◆ obs ││ ▲   │   │
│ ◇ SOC       ││ │ 観測事実 3   NOC を開く→││ 観測 4 AI 1  SOC→ ││ would ││ →   │   │
│ ◇ NOC       ││ └────────────────────────┘└───────────────────┘└───────┘└─────┘   │
│             ││ ┌実行モード┬能力(権限ではない)┬監査┬到達性┬任務サービス┬電力・温度┐ │
│ ◇ SUSTAIN.  ││ │observe-only│CORE          │正常│NOT MEASURED ×3 (dashed)      │ │
│ ◇ RECOVERY  ││ └──────────┴──────────────┴────┴──────────────────────────────┘ │
│             ││ ┌SOC セキュリティ運用 ▲ [開く]┐┌NOC ネットワーク運用 ◆ [開く]┐      │
│             ││ │ 1 総数 │2 保持行│3 sev│2 would││ 1 v4 │0 v6│988 kbps│NOT MEAS.│  │
│ authority   ││ └───────────────────────────────┘└──────────────────────────────┘ │
│ [ログアウト] ││ ┌状況図 (uplink ─ node ─ Edge / KL · M.I.O.)──┐┌上流の通信量 ▮▮▮▮ ┐ │
│             ││ ┌保存容量 ◔┐┌unit 状態マップ ●●●○┐┌セットアップの進行 ▭▭▣▭┐        │
│             ││ ┌担当者が次にすること  1. … [SOC を開く]  2. … (command, text) ┐ │
└─────────────┘└────────────────────────────────────────────────────────────────┘
```

| Element | Source | Freshness / epistemic kind |
| --- | --- | --- |
| Q1–Q4 | `summary.communication/events/response/next` and their `basis` | as each basis; kinds kept apart (observed, ai_inference, edge_decision, execution_result) |
| 実行モード | `authority` (fixed observe-only) | build fact |
| 能力の状態 | `capability.state`, `capability.source.kind` | evaluated; a capability state, **not** an authority level |
| 監査 | `health[subject=audit]` with access | snapshot (auditd) |
| 到達性 | `noc.not_measured[uplink.reachability]` | not measured: no active check exists |
| 任務サービスの健全性 | — | not measured: no independent service probe exists |
| 電力・温度・負荷 | — | not in the read model (UI-04) |
| SOC digest | `summary.events.basis[open_incidents_total]` (intake ledger), `[open_incidents_listed]` (retained list: count, shown, most severe), `summary.response.basis[would_not_executed]` | snapshot; a list that cannot be used counts nothing (not 0) |
| NOC digest | `noc.snapshot.uplink.ipv4/ipv6.value.table_main.default_routes`, egress interface `quality.rx_bps/tx_bps` | snapshot (`written_at`); throughput is one ~1 s interval per observation |
| Situation map, throughput, storage, units, track | see [design.md §4](design.md#4-components) | as their sections |
| 担当者が次にすること | `summary.next.items` (`screen` mapped onto the five screens, `command` shown as text) | evaluated |

### 2. SOC

```
┌ SOC セキュリティ運用 ─────────────────────────────────────────────────────────┐
│ banner: facts / Edge would (not executed) / execution result / advice / refs │
│ ┌SOC digest (as on INTEGRATED) ───────────────────────────────────────────┐ │
│ [全件をカードで表示]  絞り込み [すべて▾]  並び順 [重大度▾]                    │
│ ┌保持一覧 N 行 (最大 100) ── 最終観測 │ 重大度 │ 状態 │ Edge would │ 説明 │ 根拠 ┐ │
│ └──────────────────────────────────────────────────────────────────────┘ │
│ ┌selected incident: facts │ Edge would │ 実行結果 none │ advice (kind) │ citations │ handoff ┐ │
│ SOC の情報源: Edge 受信 (intake) │ 一覧 snapshot │ 保持範囲 │ Edge 鮮度 │ 監査 │ KL │ M.I.O. │
│ ▸ 詳細ビュー：Edge・実行モード・説明器                                          │
│ ▸ 詳細ビュー：M.I.O. の助言経路                                                 │
│ ▸ 詳細ビュー：Knowledge Lite と引用元                                           │
└──────────────────────────────────────────────────────────────────────────────┘
```

| Element | Source | Notes |
| --- | --- | --- |
| Total vs retained | intake `open_incidents` vs `edge_loop.recent.snapshot.incidents` | Always two numbers; a disagreement is said with its direction (`incident_list_incomplete`, `incident_list_ahead_of_intake`) |
| Table and detail | `edge_loop.recent.snapshot.incidents[]` | #415 mechanics unchanged; no source address (the read model has none) |
| Edge decision | `edge_decision` (`kind: would`, `executed: false`) | Never shown as executed; execution result fixed `none` (`nexus_accepts_observe_only`) |
| Advice | `explanation.content_kind`, slow result in its own block | AI advice labelled as inference, deterministic guidance labelled as such. See UI-03 for the guidance panel and the "MODEL NOT PROVIDED" wording |
| Knowledge refs | `explanation.knowledge_refs[]`, `knowledge_lite`, `knowledge_status` | shortened digest, generation, freshness, citation state |
| Handoff | `/api/handoff/<id>` (shipped code, unchanged byte for byte) | fetch, digest check in the browser, then save; disabled in fixture mode |

### 3. NOC

```
┌ NOC ネットワーク運用 ─────────────────────────────────────────────────────────┐
│ ┌NOC digest ─────────────────────────────────────────────────────────────┐ │
│ ┌上流（既定経路）──────────────────────┐┌上流の通信量（受動観測） ▮▮▮ ─────┐ │
│ │ IPv4 既定経路 1・出口 ifindex 2       ││ 受信 988 kbps / 送信 0 bps         │ │
│ │ IPv6 既定経路 0                       ││                                    │ │
│ │ 到達性 NOT MEASURED（能動確認をしない）││                                    │ │
│ ┌interface ── ifindex │ 役割 ROLE UNKNOWN │ operstate │ carrier │ MTU │ 速度 │ RX/TX │ err/drop Δ │ addr │ DHCP ┐ │
│ ┌DNS 設定・経路表 ── resolv.conf kind・counts │ resolved upstream │ 名前解決 NOT MEASURED │ routes ┐ │
│ ▸ 詳細ビュー：観測の許可・ゲートウェイ観測                                     │
│ ▸ 詳細ビュー：NOC 受動観測の全項目                                             │
└──────────────────────────────────────────────────────────────────────────────┘
```

| Element | Source | Notes |
| --- | --- | --- |
| Uplink | `noc.snapshot.uplink.ipv4/ipv6` (main and other tables, `linkdown`, `dead`) | An observed route is not reachability |
| Interface table | `noc.snapshot.interfaces.value[]`: `operstate`, `carrier`, `mtu`, `speed_mbps`, `quality` (bps, error and drop deltas), `addresses` (counts), `dhcp` | Keyed by ifindex; no name or address (inventory confidentiality §6). Each cell keeps its own `state`/`reason`; an unknown cell says so |
| Role | `noc.role` | ROLE UNKNOWN unless commissioning evidence is provided (`role_evidence_not_provided`); never inferred from the default route |
| DNS / routes | `noc.snapshot.dns.*`, `noc.snapshot.routes` | Counts only; resolution not measured |
| Observation permission | `observation`, `gateway_observation` (ADR-0017, ADR-0018), gateway units from `services` | Evaluated; a ready word expires with `valid_for_ms`. A ready gateway signed with no protected Ethernet port shows that line (`protected_ethernet`, ADR-0026) |

### 4. SUSTAINMENT

```
┌ SUSTAINMENT 作戦持続 ─────────────────────────────────────────────────────────┐
│ ┌保存容量 ◔ 50.0% ┐┌unit の状態マップ ●●●●○○ ──────────────────────────────┐ │
│ ┌任務サービスの継続 ？ unknown: no independent service observation ──────────┐ │
│ ┌資源テレメトリー  電源 │ CPU 待ち │ メモリ │ I/O 待ち │ 温度 │ throttle ━━ ┐ │
│ ┌能力の状態 CORE（権限ではない）・HG-05・維持 [chips]・喪失 [chips] ─────────┐ │
│ ▸ 詳細ビュー：保存容量・サービス・M.I.O. の上限                                │
└──────────────────────────────────────────────────────────────────────────────┘
```

| Element | Source | Notes |
| --- | --- | --- |
| Storage | `storage.locations[]` (`statvfs_at_read`) | measured at status time |
| Units | `services.snapshot.units[]` | inactive is not a fault (governed units stay masked until activation) |
| Mission continuity | — | unknown by design: appliance uptime is not mission continuity |
| Resources | `resources` (`host_files_at_read`, ADR-0020) | values as read, each group with its own state; a group not read is NOT MEASURED with its reason; a read model without the section shows all as NOT MEASURED; bars are the number in 5% steps; no threshold, score or remaining time |
| Capability | `capability.state/retained/lost/source`, `setup.hg05` | HG-05 unmeasured is shown as such; no threshold or remaining time |
| M.I.O. ceiling | `operator_view` (S-04) | profile, provider, confirmations; displayed, never actionable |

### 5. RECOVERY

```
┌ RECOVERY 復旧・証拠・引継ぎ ─────────────────────────────────────────────────┐
│ banner: commands are shown, never run                                         │
│ ┌セットアップの進行 ▭▭▣▭▭ (next ringed) ─────────────────────────────────────┐ │
│ ┌step cards (status, reason, next command as text)┐┌provider admission・HG-05┐ │
│ ┌復旧：インシデントチェーン (only when broken) ┐┌health: units┐┌health: audit┐ │
│ ┌unit map┐┌証拠の引継ぎ → SOC を開く┐┌次の操作 (status next_actions)┐┌missing profiles┐ │
│ ▸ 詳細ビュー：Fabric・継続するもの                                             │
└──────────────────────────────────────────────────────────────────────────────┘
```

| Element | Source | Notes |
| --- | --- | --- |
| Steps and track | `setup` (`azazel-nexus setup --json`) | `not_in_fixture` in fixture mode |
| Chain recovery | `edge_loop.explainer.snapshot.chain_broken`, `recovery_hint` | hint shown as text |
| Health | `health[]` with access | audit chain state is `health[audit]` |
| Next actions | `next_actions[]` | terminal-only summaries stay terminal-only |
| Handoff | per incident on SOC | the procedure is explained here, executed nowhere |

## Missing data

What the requested screens name and the read model does not carry. Each stays
**NOT MEASURED** / **UNKNOWN** on screen; none is estimated.

| Requested | Status | Owner |
| --- | --- | --- |
| Battery level, AC/battery, power draw | not in read model | UI-04 (ADR + security review before any new path) |
| CPU use, CPU/memory/IO pressure (PSI), memory use | not in read model | UI-04 |
| Temperature, thermal throttling | not in read model | UI-04 |
| HG-05 Core reserve measurement | `setup.hg05` word only; unmeasured on every current host | #115 / HG-05 |
| Reachability, DNS resolution | not measured (no active check by design) | owner decision (noc-observation §5) |
| Mission-service health | no independent service probe | #190 / #4 (operational-sustainment §Evaluation) |
| Interface roles | `role_evidence_not_provided` | commissioning wiring, owner decision |
| History, trends | no retained history in the read model | not planned; the throughput strip is page-local and says so |
| Defensive effect, time gained (Temporal Advantage) | no comparison data in the read model | #4 / Azazel #67 after First Defense (#513); UI-05 |
| Audit record count and capacity | `health[audit].detail` text only | UI-03 to check what auditd's snapshot can expose |
