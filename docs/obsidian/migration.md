# OBSIDIAN — migration, evaluation and work units (#523)

Status: **plan and record.** The owner adopted OBSIDIAN on 2026-12-09
([ADR-0019](../adr/0019-obsidian-operator-console.md)) and asked for UI-01 to
UI-06 in sequence, with UI-04 stopping at its design ADR and security review
and UI-06 run on the pilot machine by the same static-file bind mount as the earlier
preview. Base: `main` at `ad5c0c8`. Each unit's record is at the end.

## Shipped UI to OBSIDIAN

Nothing the shipped page shows is dropped. Each shipped card moves to one
screen; the shipped "専門情報" cards are built by one function
(`detailCards()`) and each is placed in exactly one detail view
(`test_the_shipped_cards_are_all_still_placed`).

| Shipped screen / card | OBSIDIAN location |
| --- | --- |
| 概況: four answers | INTEGRATED question board (with basis counts and links) |
| 概況: next steps | INTEGRATED 担当者が次にすること; `screen` codes mapped (`overview→integrated`, `incidents→soc`, `knowledge→soc`, `noc→noc`, `setup→recovery`, `detail→` the screen of the first stale source, else recovery) |
| インシデント: intake, recent list cards | SOC, "SOC の情報源" |
| インシデント: card list / #415 table | SOC; the table is the default, the card list one press away |
| インシデント: detail, citations, handoff | SOC (handoff code identical to shipped, `test_the_handoff_code_is_the_shipped_code`) |
| #415 overview cards (retained coverage, intake freshness, audit, KL, M.I.O.) | SOC, "SOC の情報源" |
| NOC: passive observation tree | NOC, detail view "NOC 受動観測の全項目" (plus the new table, uplink and DNS cards drawn from the same section) |
| Knowledge: all cards | SOC, detail view "Knowledge Lite と引用元" |
| 専門情報: Edge, 実行モード | SOC, detail view "Edge・実行モード・説明器" |
| 専門情報: explainer | SOC, same detail view |
| 専門情報: Edge intake | superseded by SOC's own intake card (same source, more fields) |
| 専門情報: M.I.O. route and its snapshot | SOC, detail view "M.I.O. の助言経路" |
| 専門情報: Knowledge Lite and its snapshot | SOC, Knowledge detail view (as on the shipped Knowledge screen) |
| 専門情報: observation, gateway observation, gateway units | NOC, detail view "観測の許可・ゲートウェイ観測" |
| 専門情報: NOC | NOC, detail view "NOC 受動観測の全項目" |
| 専門情報: operator view (M.I.O. ceiling, provider) | SUSTAINMENT detail view |
| 専門情報: services, storage (with audit fallback) | SUSTAINMENT detail view |
| 専門情報: Fabric, 継続するもの | RECOVERY detail view |
| セットアップ・復旧: steps, track, provider admission, chain recovery, health, next actions, missing profiles | RECOVERY |
| セットアップ・復旧: units table, storage table | SUSTAINMENT (RECOVERY keeps the unit map for failed-unit diagnosis) |

## Migration path

1. **UI-01 (this change).** Design documents, tokens, prototype in
   `prototypes/obsidian/`, preview tool, tests. The runtime package and its
   tests are untouched; the shared stub-DOM harness gains environment
   overrides for screen ids, defaulting to the shipped ones.
2. **Design review and ADR** (owner). Accept, amend or reject OBSIDIAN as the
   presentation target, including the five-screen navigation, the SOC table
   default and the token set.
3. **UI-02 adoption PR.** Replace `ui_static/` with the reviewed files in one
   change; update `operator-ui.md`, the shipped tests that pin screen ids and
   card titles (`test_names_are_distinct`, `ui_poll_harness.js` defaults,
   `handoff_card.test.js`, the storage title pin), and the browser record.
   Rollback is reverting that one commit: the server, read model and labels
   vocabulary do not change.
4. **Not in First Light.** The pinned candidate (#478) keeps its UI; the new
   UI is not deployed to a pilot node without approval.

## Work units

| Unit | Goal | Depends on | Gate before work | Stop conditions |
| --- | --- | --- | --- | --- |
| UI-01 | Design system, information design, fixture prototype | #523 | none beyond #523 (design + fixture prototype permitted) | any change to runtime, read model or First Light candidate |
| UI-02 | Adopt OBSIDIAN for INTEGRATED, SOC, NOC on the existing `/api/view`; normal, fault, missing and stale fixtures; regression | UI-01 review, ADR | owner design approval | a field that needs a new projection or endpoint (separate approval) |
| UI-03 | M.I.O. guidance, audit and recovery integration (deterministic vs AI advice, MODEL NOT PROVIDED, audit freshness/capacity, recovery procedures, handoff) | UI-02 | for audit capacity: what auditd's snapshot exposes; any new field needs the owning contract | any control that executes recovery, restart, isolation or configuration |
| UI-04 | Resource telemetry (power, PSI, memory, thermal) for SUSTAINMENT | UI-02; #115 measurements | **design ADR and security review before any new data path**; measured collection overhead on the pilot | overhead outside the pre-registered budget; any new privilege |
| UI-05 | Sustainment and defensive-effect views (mission continuity, SOC/NOC correlation, Temporal Advantage, conditional endurance) | UI-04; First Defense #513; #4 / Azazel #67 comparison data | owning contracts (Fabric for shared records) | any score or causality not supported by independent observation |
| UI-06 | Pilot usability, performance, fault tolerance, security, endurance | UI-02…05 as applicable | owner approval for hardware; pre-registered thresholds | none of its results may be replaced by VM or CI results; NOT RUN is recorded as such |

## Evaluation plan (UI-06, linked to #93, #4, #115)

Pre-register before any run: tasks, comparator (shipped UI vs OBSIDIAN,
counterbalanced), participants, thresholds, stop rules.

* Tasks (from #523): find current observation and defense state; identify the
  most severe incident; locate where communication is lost; distinguish
  suspected attack from congestion without inferring causality; identify
  stale and unmeasured data; find the next approved check; hand off evidence;
  inspect legitimate-service impact of an Edge decision.
* Measures: correct completion, correct abstention, unsafe choices, time,
  errors, non-completion; NASA-TLX as a supplementary subjective measure.
* Performance: first paint, tab switch, `/api/view` time, browser CPU and RSS,
  UI service RSS, storage I/O, power and temperature, against the shipped UI
  and with the UI stopped.
* Fault cases: the list in #523 UI-06 D; UI failure must not stop Core or Edge
  (already pinned for the unit by `test_nothing_depends_on_the_ui_so_stopping_it_stops_nothing`).

## Evidence chain

Source → finding → hypothesis → requirement → implementation → experiment →
evidence → review, using [operational-sustainment-evidence.md](../operational-sustainment-evidence.md)
(and its pending extension in PR #524). For UI-01 the chain stops at
implementation: literature and the prototype are design inputs, not evidence
that operators do better with OBSIDIAN.

| Requirement | Source | Implementation | Evidence so far |
| --- | --- | --- | --- |
| Few decision-tied answers first | ADP 6-0 CCIR (analogy); Endsley 1995 levels 1–3 | Question board, constraint strip | none (UI-06) |
| Facts, inference, decision and execution kept apart | operator-ui.md basis kinds; FM 5-0 running estimate (analogy) | basis chips; SOC blocks | shipped tests on the reused code |
| Age shown, refresh never rejuvenates | Yates et al. 2021 (AoI); #523 third pass | every card shows observation time from the source | UI tests (`observation_freshness` harness mode) |
| Constraints visible, unknowns explicit | Vicente & Rasmussen 1992 (EID); Naikar & Elix 2016 (CWA) | constraint strip, NOT MEASURED gauges, ROLE UNKNOWN | `test_ui_obsidian.py` |
| SOC and NOC coequal | owner clarification 2026-12-07 | twin digests, adjacent tabs | `test_ui_obsidian.py` |

## Records

### UI-01

| Item | Value |
| --- | --- |
| Issue | #523 (UI-01) |
| Base | `main` `ad5c0c8` |
| Files | `docs/obsidian/*.md`, `prototypes/obsidian/*`, `tools/obsidian_prototype.py`, `tests/unit/test_obsidian_prototype.py`, `tests/unit/ui_poll_harness.js` (env overrides, shipped defaults unchanged) |
| Not changed | runtime package, `ui_static/`, read model, labels vocabulary, units, First Light candidate |
| Tests | `PYTHONPATH=src:runtime/src:tests/unit:. python3 -m pytest -q -p no:cacheprovider tests/unit/test_obsidian_prototype.py tests/unit/test_ui_*.py tests/unit/test_runtime_boundary.py` |
| Browser | prototype viewed in Chrome on macOS via `tools/obsidian_prototype.py` with the `loop` and `stale` scenarios; no VM, no hardware |
| Go/No-Go | Go for design review. No-Go for adoption until the review and ADR. |

### UI-02

| Item | Value |
| --- | --- |
| Issue / decision | #523 (UI-02), ADR-0019 accepted by the owner 2026-12-09 |
| Base | UI-01 branch (`design/523-ui01-obsidian`, PR #527) |
| Change | `ui_static/` replaced by the OBSIDIAN files; `prototypes/obsidian/` removed; the preview tool renamed `tools/ui_fixture_preview.py` and reading `ui_static/`; `operator-ui.md`, `soc-dashboard.md` updated; tests that pinned the six screens updated (`test_names_are_distinct`, `ui_poll_harness.js` defaults, `handoff_card.test.js` switches to the card list where it exercises it, the storage title pin, the screen-order check) |
| Not changed | server, `ui-model/1`, read model, labels vocabulary (three next-step sentences reworded to the new screen names), units, First Light candidate |
| Fixtures | the repository's demo fixture and the status read model's ten test scenarios (normal, absent, stale, refused, ledger missing and broken, Edge variants), selectable in the preview tool; no hand-written state |
| Tests | `PYTHONPATH=src:runtime/src:tests/unit:. python3 -m pytest -q -p no:cacheprovider tests/unit/test_ui_obsidian.py tests/unit/test_ui_serve.py tests/unit/test_ui_labels_and_open_state.py tests/unit/test_ui_read_leaves.py tests/unit/test_ui_model_and_login.py tests/unit/test_ui_serve_handoff.py tests/unit/test_runtime_boundary.py tests/unit/test_operator_view.py`: 331 passed, 6 failed (the real-process tests, which need Linux's `SO_ACCEPTCONN`; the same 6 fail on `main` on macOS) |
| Go/No-Go | Go for review. Not merged; not on a pilot node. |

### UI-03

| Item | Value |
| --- | --- |
| Issue | #523 (UI-03) |
| Base | UI-02 branch (`feat/523-ui02-obsidian-adopt`, PR #528) |
| Change | Guidance panel on all five screens (deterministic, advisory, MODEL NOT PROVIDED without an available provider); audit chain card on RECOVERY from `health[audit].capacity`; RECOVERY facts include a broken explainer chain and failed units; SOC opens on its incidents and shows guidance after them |
| Data | existing `ui-model/1` only. `operator_view.provider` (state, reason codes), `health[audit].capacity` (`AUDIT_CAPACITY_FIELDS` and `rate_limited_total`), `summary.next`, `pending` |
| Not done | Audit record **count** is not in auditd's snapshot (it reports bytes and segments); shown as what it is, not estimated. AI-generated guidance: none exists in this build (ADR-0016); the incident card's existing AI and deterministic advice blocks are unchanged. Handoff (`/api/handoff/`) unchanged. |
| Tests | as UI-02, plus three UI-03 checks in `test_ui_obsidian.py` |
| Go/No-Go | Go for review. Not merged. |

### UI-04

| Item | Value |
| --- | --- |
| Issue | #523 (UI-04) |
| Base | UI-03 branch (`feat/523-ui03-guidance-audit`, PR #529) |
| Scope set by the owner | Investigation, design ADR and security review only; no new code path until accepted |
| Change | [ADR-0020](../adr/0020-resource-telemetry-at-read.md) (proposed), [resource-telemetry-review.md](resource-telemetry-review.md); the SUSTAINMENT gauge note names ADR-0020 |
| Investigation | Pilot machine, 2026-12-09, unprivileged and read-only: PSI, meminfo, AC and battery, `x86_pkg_temp`, throttle counters are world-readable and cost about 1.6 ms wall per round; ACPI zones cost about 29 ms; RAPL is root-only |
| Not done | Any implementation; the in-sandbox read check on the pilot (an acceptance item) |
| Go/No-Go | No-Go for implementation until the owner accepts ADR-0020 and the review. (Accepted 2026-12-09; see "ADR-0020 implementation" below.) |

### UI-05

| Item | Value |
| --- | --- |
| Issue | #523 (UI-05) |
| Base | UI-04 branch (`docs/523-ui04-resource-adr`, PR #530) |
| Change | SUSTAINMENT: continuity matrix (seven axes, no total), defensive-effect and endurance cards stating why nothing is shown; INTEGRATED: SOC/NOC overlap table by time only |
| Data | existing `ui-model/1` only. The overlap uses the latest NOC snapshot (no history exists) and the retained incidents' `last_seen` |
| Not done | Temporal Advantage measures (need First Defense #513 and the #4 / Azazel #67 comparison), conditional endurance (needs measured discharge under a declared workload and mission-service observation), resource axes beyond storage (ADR-0020 pending) |
| Tests | as UI-03, plus three UI-05 checks in `test_ui_obsidian.py`; 337 passed, 6 failed (real-process, macOS) |
| Go/No-Go | Go for review. Not merged. |

### UI-06

| Item | Value |
| --- | --- |
| Issue | #523 (UI-06) |
| Base | UI-05 branch (`feat/523-ui05-sustainment-view`, PR #531) |
| Authority | Owner, 2026-12-09: place OBSIDIAN on the pilot machine by the preview's bind mount and measure |
| Plan | [ui06-pilot-test-plan.md](ui06-pilot-test-plan.md), registered before measuring (`406e86f`) |
| Results | [ui06-pilot-results.md](ui06-pilot-results.md): A1, A2, C1–C3, D1, D2, E1–E5, F1 pass; C4, C5 reported; operator, touch, on-device browser, battery and fault cases NOT RUN |
| Node state | OBSIDIAN served on the pilot through the preview drop-in; v2 backup kept; installed Nexus unchanged |
| Go/No-Go | Go for review of UI-01…06 as a series. Definition of Done for #523 **not** met: operator evaluation, touch, on-device cost and fault tolerance remain open. |

### ADR-0020 implementation

| Item | Value |
| --- | --- |
| Issue | #523 (follows UI-04) |
| Base | UI-06 branch (`test/523-ui06-cf20`, PR #532), because the SUSTAINMENT screen it changes is UI-05's |
| Authority | Owner accepted ADR-0020, 2026-12-09 |
| Change | `azazel_nexus.host_resources` (read-only reader), status-view section `resources` (additive, schema unchanged), one `resources:` line on the text screen, `ui_model.UI_SECTIONS`; SUSTAINMENT shows the values, the constraint strip and the continuity matrix count what was read |
| Acceptance check | Pilot machine under the UI unit's sandbox: every source readable; 2.5 ms wall, 1.9 ms CPU per read (budget 5 ms / 2 ms) |
| Tests | `test_host_resources.py` (read-only opens, no identity file, failure reasons, none for missing), allowlist and demo fixture extended, golden texts gain one line, two static UI checks |
| Not done | Installing a build with the section on the pilot (the installed Nexus stays pinned); history, trends, thresholds, endurance |
| Go/No-Go | Go for review. Not merged. |
