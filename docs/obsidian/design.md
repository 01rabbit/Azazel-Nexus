# OBSIDIAN — operator console design system (#523 UI-01)

Status: **implemented** in `runtime/src/azazel_nexus_runtime/ui_static/`
([ADR-0019](../adr/0019-obsidian-operator-console.md), accepted 2026-12-09);
checked in a browser on macOS with fixtures only. It does not change the
pinned First Light candidate (#478) or First Defense (#513). Nothing has run on
the target hardware unless [migration.md](migration.md) records it.

Companion documents: [screens and data sources](screens.md),
[migration, evaluation and work units](migration.md). On a developer's
machine, `tools/ui_fixture_preview.py` shows the page on a saved read model.

## 1. What the console is for

Azazel-Nexus is a Cyber Operational Sustainment System: a field-deployable,
integrated SOC/NOC system that helps sustain mission-critical operations under
cyber threat, disruption and resource constraints. SOC and NOC are coequal
foundations; operational sustainment is their shared purpose
([operational-sustainment.md](../operational-sustainment.md)).

The console is read-only. Edge's deterministic arbiter is the only decision
and enforcement authority; Nexus observes, records, explains and shows. The
console adds no control, no endpoint, no read leaf, no polling loop and no
data path. It reads `GET /api/view` (`azazel-nexus/ui-model/1`) exactly as the
shipped page does, through the same login, session, CSRF, Host check, headers
and CSP.

## 2. Art direction

| | |
| --- | --- |
| Audience | Field SOC/NOC operators on a rugged tablet of the pilot machine's class: technically literate, working long shifts, often degraded connectivity, sometimes in daylight. They want four answers fast (is communication kept, what is happening, what is Edge doing, what do I do next) and then evidence. They are poorly served by decoration and by numbers whose provenance they cannot check. |
| Emotional objective | Calm control, with correct wariness of what is not known. The console must never offer reassurance the evidence does not support. |
| Visual concept | A command post's common operational picture rendered as premium technical instrumentation: a carbon work surface under an indigo-navy rail, navy-tinted instrument panels, hairline rules, a precise grid. Restraint is the brand. |
| Metaphors | The situation map (nodes and observed paths: solid only where a passive observation saw the path, dashed elsewhere). The instrument panel with honest empty gauges ("NOT MEASURED" where the read model has no value). The constraint strip, a placard of what the console cannot tell. The stage track for setup and recovery. |
| Rejected | World maps, simulated attack trails, invented radar charts, glow, permanent animation, a single "mission score" or "sustainment index". Each either shows something the read model does not carry or hides an unknown. |

Operational-art rationale (by analogy, not a military requirement): the four
questions are the screen's commander's critical information requirements, few
and tied to decisions (ADP 6-0 §2-77, §2-78); every answer keeps its basis
(observed, AI inference, Edge's decision, execution result) as a running
estimate keeps facts apart from assumptions (FM 5-0 C-2); every picture carries
its observation time because command and control assumes degraded,
intermittent links (FM 3-0 §8-23). Human-factors sources are those of #523:
situation awareness levels (Endsley 1995), ecological interface design
(Vicente & Rasmussen 1992), age of information (Yates et al. 2021), cognitive
work analysis (Naikar & Elix 2016). They are design inputs, not evidence that
this console works; see [migration.md](migration.md#evidence-chain).

## 3. Tokens

All tokens are CSS custom properties in `ui_static/app.css` `:root`.
The six brand colours are the owner's brand palette (2026-12-12); crimson,
emerald, silver and slate are the state and text colours the earlier owner
palette set, kept because the brand palette has no red or green. Derived
tokens exist only where a base colour fails a contrast requirement or a role
needs a neutral.

### Colour

| Token | Value | Role | Contrast (measured, WCAG 2.x) |
| --- | --- | --- | --- |
| `--carbon` / `--bg` | `#101820` | Base background | — |
| `--indigo-navy` / `--rail` | `#182E4C` | Brand ground: the navigation rail | — |
| `--card` (derived) | `#18263A` | Panels | 1.17:1 to carbon (separation by rule, not by fill) |
| `--titanium` / `--fg` | `#C4C9CF` | Primary text; the product name | 9.15:1 on card, 10.74:1 on carbon, 8.22:1 on indigo navy |
| `--cyan` / `--accent` | `#13C8E5` | Brand: selected screen, focus, primary control, links. Never a state. | 7.57:1 on card, 6.79:1 on indigo navy; carbon on cyan 8.88:1 |
| `--amethyst` | `#7938D9` | Brand rule under the mark only (Cyan into Amethyst). Carries no meaning and no text. | 2.45:1 on card: below 3:1, so never an edge or a mark |
| `--hazard` / `--warn` | `#E9AF19` | Caution | 7.70:1 on card |
| `--crimson` / `--bad` | `#D74949` | Confirmed severe abnormality only: fills and edges | 3.59:1 on card (≥3:1 non-text) |
| `--bad-ink` (derived) | `#E86A6A` | Crimson-family **text** on card | 4.87:1 |
| bad badge | carbon on crimson | Badge for a `bad` word | 4.21:1 |
| `--emerald` / `--ok` | `#4ADE80` | **Confirmed** normal only (the label table's `ok` words) | 8.75:1 on card |
| `--silver` | `#E5E7EB` | Emphasised text (the selected and hovered screen names) | 12.32:1 on card |
| `--slate` / `--muted` | `#9CA3AF` | Secondary text, provenance | 6.01:1 on card, 5.39:1 on indigo navy |
| `--unknown` (derived) | `#C3C8D2` | Unknown, stale, not measured: always with a dashed edge and "？" | — |
| `--info`, `--data` (derived) | `#9DB4CC` | Information words and measured quantities (bars, ring, observed path): a neutral steel, so a measurement never reads as a state or as the brand | 7.14:1 on card |
| `--control` (derived) | `#6A7FA0` | Control edges | 3.74:1 on card, 4.39:1 on carbon |

The brand mark (`ui_static/mark.png`, also the favicon) and the logo on the
login screen (`ui_static/logo.png`) are the owner's artwork, reduced in size.

Rules:

* Brand and state never share a colour. Cyan marks identity and
  interaction; state colours mark state words from the label table.
* Red is not decoration. Crimson appears only for a `bad` word.
* Colour is never alone: every state keeps its word, its mark (● 正常 ▲ 注意
  ■ 異常 ？ 不明 ◆ 情報) and its edge style (solid, double, heavy, dashed). This
  is the shipped label table, unchanged.
* Only words the label table marks `ok` are green (`test_unknown_unmeasured_and_stale_words_are_never_healthy`).

### Type, space, shape

| Token | Value |
| --- | --- |
| Sans | Noto Sans JP, Noto Sans CJK JP, Hiragino Sans, Meiryo, system UI. **No web font** (CSP has no `font-src`); a kiosk installs `fonts-noto-cjk` as a deployment choice. |
| Mono | `ui-monospace`, SF Mono, Menlo, Consolas, DejaVu Sans Mono: identifiers, codes, counts, screen names in Latin |
| Numerals | `tabular-nums` everywhere |
| Base size | 16 px; facts 1.5 rem; secondary 0.72–0.8 rem (never below 11.5 px at 100 %) |
| Spacing | 0.25 rem steps; panel padding 1 rem; grid gap 1 rem |
| Radius | 4 px (`--radius`): instrument, not toy |
| Rules | 1 px hairlines `--line` `#2A3B55`, `--line-strong` `#3A5072`; state edges 2–7 px with distinct styles |
| Targets | 44 px minimum, 48 px for navigation and detail-view toggles (touch) |
| Motion | Background and border colour transitions of 120 ms, only under `prefers-reduced-motion: no-preference`. No animation otherwise. |

## 4. Components

Each component is drawn from fields the read model already carries; a missing
or unreadable input is drawn as unknown, never as normal. Quantised shapes use
classes (`.bar.lv-0…20`, `.ring.p-0…100` in 5 % steps) because the CSP forbids
inline style; the exact number is always printed beside the shape.

| Component | Purpose | Source fields |
| --- | --- | --- |
| Navigation rail | Five screens; SOC and NOC adjacent and equal. Becomes a wrapping top bar below 62 rem. Arrow keys, Home and End move between tabs. | — |
| Question board | The four answers, each with its word, its basis counts by kind, and a link to the screen that holds the evidence | `summary.*` |
| Constraint strip | What the console cannot tell, always in view: execution mode, capability state (not authority), audit, reachability, mission-service health, resource telemetry | `capability`, `health`, fixed facts of the build |
| SOC / NOC digests | Equal-width pair of key facts with source lines | `summary.events` basis, `summary.response`, `noc.snapshot` |
| Fact | A large value, what it is, where it came from. A value that was not observed is "NOT MEASURED", never 0. | — |
| Situation map | Uplink, this node, Edge, Knowledge Lite, M.I.O.; links solid only where observed | `summary.communication`, `edge_core`, `services`, `knowledge_lite`, `mio` |
| Throughput strip | One bar per NOC observation of the default route's egress interface, kept only while the page is open | `noc.snapshot.interfaces[].quality` |
| Storage ring | Free share of the state filesystem | `storage.locations[state_root]` |
| Unit map | One tile per unit with its state word; stopped is not a fault | `services.snapshot.units` |
| Stage track | Setup steps with the next one ringed | `setup.steps`, `summary.next` |
| Interface table | One row per ifindex; ROLE UNKNOWN without commissioning evidence; link facts, not reachability | `noc.snapshot.interfaces`, `noc.role` |
| Honest gauges | Resource telemetry the read model lacks, shown as NOT MEASURED with its candidate source and the work unit that would add it | none (by design) |
| Detail view | The shipped UI's cards for a domain, folded; open state survives refresh, discarded on logout | as the shipped cards |
| Guidance panel (UI-03) | On every screen: observed facts, current constraints, missing information and the read model's own next checks for that screen. Deterministic and advisory; says MODEL NOT PROVIDED unless `operator_view.provider.state` is `available`. Sends nothing, adds no control. | `summary`, `pending`, `operator_view.provider`, the screen's sections |
| Audit chain card (UI-03) | auditd's snapshot: chain verification, size and segments, free space against auditd's own warning thresholds, rate-limited summaries; a warning is shown first, the snapshot's word is kept; withheld fields are named | `health[audit].capacity`, `withheld`, `source` |
| Continuity matrix (UI-05) | Seven separate axes (Nexus itself, defensive capability, path, mission-essential service, resources, observation confidence, recoverability), each with what was observed and what it does not show; no total | `services`, `capability`, `edge_core`, `summary.communication`, `storage`, source freshness, `setup` |
| Effect and endurance cards (UI-05) | Temporal Advantage and conditional endurance shown as not available, with what evidence would be needed | — (by design) |
| SOC/NOC overlap (UI-05) | Incident `last_seen` beside NOC observations (error/drop deltas, link down, path down) within 5 minutes, with the gap in seconds and a fixed note that time proximity is not a cause | `edge_loop.recent`, `noc.snapshot`, `summary.communication` |
| Incident table and detail | #415's table (sort, filter, selection kept across refresh) as SOC's default; the card list one press away; facts, Edge *would*, execution result, advice, citations, provenance and handoff kept apart | `edge_loop.recent` |

## 5. Constraints carried over unchanged

From [operator-ui.md](../operator-ui.md): text only via `textContent`; no
`innerHTML`, `eval` or inline handlers; `setAttribute` only for the listed ARIA
attributes, `role`, `href` and `download`; six static files (two of them the brand images); no external
resource; no query string; the fixture banner on every screen in fixture mode;
401 discards, 403/421 discard with a notice, other failures keep content under
"更新停止". The design's own checks are `tests/unit/test_ui_obsidian.py`.

## 6. Not decided here

* A high-ambient (daylight) variant: the owner palette is dark; a light or
  high-contrast mode is a UI-06 evaluation question, not assumed.
* Whether interface names may ever be shown (inventory confidentiality §6):
  they are not.
* Any new data: see [screens.md](screens.md#missing-data) and UI-04.
