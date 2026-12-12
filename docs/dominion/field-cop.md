# DOMINION Field COP — design

Status: accepted in [ADR-0021](../adr/0021-dominion-field-cop.md) on
2026-12-12 and implemented in the operator UI. Not verified: nothing here has
been evaluated with operators. The touch sizes come from one measurement on the
pilot machine ([field-touch-measurement.md](field-touch-measurement.md)).

## Principle

Give a specialist the depth to analyse, and give an operator who is not a
specialist a screen they can run safely without that knowledge.

Nexus is often the only console at a site with no SOC or NOC analyst on
hand. The field operator has to understand what is happening and reach the
right check or recovery step alone. A conventional SOC/NOC dashboard assumes
an analyst reads it; this one does not.

The screen answers four questions, in this order:

1. What is happening?
2. What does it touch?
3. What is not known yet?
4. What should I check next?

The authority rules of ADR-0019 stand. Edge alone decides and enforces.
M.I.O. advises. CORE, LITE and FULL are capability states. The page performs
nothing. An unknown is never shown as healthy, zero or available.

## Two levels of detail over one read model

| | Field view (default) | Detail view |
| --- | --- | --- |
| For | the operator on site | the analyst, or the operator working with one |
| Language | plain Japanese sentences, state words; machine codes hidden | state words with codes, evidence, timestamps, reasons |
| INTEGRATED | headline, four awareness tiles, service map, next step, what it touches, what is not known | the earlier DOMINION screen (four questions, constraint strip, SOC and NOC digests, overlap table, map, throughput, storage, units, setup track, next steps) |
| Other screens | detail views (`details.detail-view`) folded away | everything |

It is one page, not two applications. Switching the view changes presentation
only: the same `ui-model/1` document, the same requests, the same rights.

## The field INTEGRATED screen

| Part | Source | Rule |
| --- | --- | --- |
| Headline | the worst tone among the four areas | fixed sentence per tone; the areas with that tone are named, and the number of things not known is given. Unknown has its own sentence: 不明は正常ではありません |
| Awareness tiles: サービス, 脅威, 通信, 資源 | `services`, `summary.events`, `summary.communication` with `noc` routes, `resources` | the area's own state word, one count the read model carries, and the context that keeps it from being misread (stopped units before activation, a failed unit's name, a path is not reachability). A missing count is NOT MEASURED; without `resources` the resource tile says 未取得 and gives the storage free share as a note. Tap opens the area's screen |
| Service map | the product's fixed structure; each unit's observed state from `services` | lines are structure, not observed dependency, and the caption says so. Mission-critical services are a dashed node with `unknown`: neither the dependency nor the health is observed |
| Next step | `summary.next.items[0]` | the label text, who acts, and one button that opens the item's screen. A command is folded into a guided step: what it does, whether it only reads or changes the node (`sudo`), what to expect, what to do otherwise ([field-operator-tasks.md](field-operator-tasks.md)) |
| What it touches | failed units by name and function, the open incident count, other areas whose tone is `bad` or `warn` | words only; none is a judgement |
| What is not known | fixed gaps of this build (reachability, mission-service health), areas whose tone is `unknown`, unread resource groups, stale or absent sources | listed as facts; not an alarm |

Any detail is two taps away: a tile or a map group opens its screen (one), the
detail view or a card there (two).

## Second pass: fewer words, larger signs (owner review, 2026-12-09)

On the pilot the owner found the field view usable but unrefined and too wordy
for someone new to operations ("iPhone and Android are not all text"); the
spacing of the buttons was right. The field INTEGRATED screen now reads like a
phone's status screen:

- a status hero: one icon and a short phrase per tone, the areas concerned, and
  a chip with the number of things not known;
- one large action, the next step as a short verb phrase with its icon and who
  acts; its guided step is folded beside it;
- four tiles as widgets: an area icon, the area, the tone in one word with its
  icon (the full state word stays for a screen reader and in the detail view),
  one large number and one short line of context.

Icons are a vendored subset of Lucide 1.89.0 (ISC; `third_party/lucide`), built
by `tools/ui_icon_sprite.py` into an inline sprite in `index.html`: geometry
only, the license text beside it, no file or request added. Every icon sits
beside a word; none carries meaning alone.

## Colour roles (2026-12-09 review)

Measured on the first screen at the pilot's size (1087 × 563 CSS px), counting
areas filled with a strongly coloured background:

| State | Before | After |
| --- | --- | --- |
| Nothing to do (pilot-like data) | interactive blue 14.2% of the screen (the "keep watching" button) | none |
| Warning (a failed unit, an open incident) | blue 14.2%, amber 1.0% | amber 1.0% and 11 amber edges; no blue fill |

The rule, after ASM ("colour to establish the relative importance of
information") and Few ("grab your attention when it's needed"): hue is for
states. Controls stand out by luminance and shape.

- The next action is a light neutral panel with a 10 px edge in its tone when
  something is to be done, and an outline when nothing is. In NIGHT it is a dark
  panel with the tone's edge, so no bright slab lights a dark room.
- Selection (screens, view, mode) is a dark fill with an interactive underline.
- Area icons are neutral; the tone chip beside them carries the state.
- Warning and fault tiles take a 2 px edge in their tone.
- The violet is left to the brand mark (the selected screen used it before).

## Colour by meaning (owner, 2026-12-09)

Green = checked and fine, yellow = attention, red = warning, grey = not
checked. Every colour keeps its icon shape (● ▲ ■ ？) and its word, for readers
who cannot tell red from green. "All green" can only appear when everything
that can be checked was checked and found fine; what this build cannot check
(reachability, mission services) stays grey and is counted in the headline.

| Area | Green when | Otherwise |
| --- | --- | --- |
| Service | the unit observation is read and fresh, and no unit failed | a failed unit: yellow; not read or stale: grey |
| Security | no open incidents (`no_open_incidents`) | open incidents: yellow; not read: grey |
| Network | a default path is observed (`path_observed`); reachability stays a grey item | link down: red; no default route: yellow; not read: grey |
| Resources | every value read is 60% or more left and the temperature is fine | the worst value read decides; nothing read: grey |

Resource thresholds and the temperature rule are recorded in the
[ADR-0020 amendment](../adr/0020-resource-telemetry-at-read.md#amendment-colour-thresholds-owner-2026-12-09).
The resource tile shows heat bars of what is left (battery, state storage,
memory, CPU headroom) and the CPU temperature with the CPU's own limit.

DAY is the default display mode (owner, 2026-12-09): the pilot is used outdoors
and in bright rooms.

## Palette

The owner specified the Field COP palette on 2026-12-09 and the brand palette
(Indigo Navy #182E4C, Titanium #C4C9CF, Carbon #101820, Cyan #13C8E5,
Amethyst #7938D9, Hazard #E9AF19) on 2026-12-12. The brand palette now fills
the Field COP's tokens; healthy, critical and unknown keep their 2026-12-09
colours because the brand palette has no green or red. The screen is calm and
low in saturation at rest; colour appears where a state needs attention.

| Token | Value | Role | Contrast on the panel |
| --- | --- | --- | --- |
| `--fc-bg` | #101820 (Carbon) | background | — |
| `--rail` | #182E4C (Indigo Navy) | navigation rail, in every mode | — |
| `--fc-panel` | #18263A | information area | — |
| `--fc-border` | #2A3B55 | dividers (decorative only: 1.3:1) | — |
| `--fc-text` | #C4C9CF (Titanium) | primary text | 9.2:1 |
| `--fc-interactive` | #13C8E5 (Cyan) | what can be pressed, selection, focus | 7.6:1 |
| `--fc-healthy` | #5BA99A | `ok` words only | 5.5:1 |
| `--fc-warning` | #E9AF19 (Hazard) | warning | 7.7:1 |
| `--fc-critical` | #F87171 | fault | 5.5:1 |
| `--fc-unknown` | #8290A0 | unknown | 4.7:1 |
| `--fc-joint` | #A57BEB (Amethyst, lightened) | Azazel brand and joint SOC/NOC work only | 4.8:1 |

Amethyst itself (2.5:1) is below 3:1 on the panel, so it appears only
in the rule under the mark (Cyan into Amethyst). In day mode Cyan, Amethyst and
Hazard are darkened to #0A7A8F, #5E2BB0 and #7A5600 (5.0:1, 8.6:1 and 6.7:1 on
white); the rail stays Indigo Navy.

Control edges use `--control` #6A7FA0 (3.7:1 on the panel, 4.4:1 on the
background), because the border colour is too faint for a control. Every
state keeps its word and symbol (● ▲ ■ ？ ◆) beside its colour, and unknown
keeps a dashed edge.

## Display modes

All four use the same design system and the same data. None is a separate
monitoring system.

| Mode | When | What changes |
| --- | --- | --- |
| 標準 | default | as above |
| DAY | outdoors, bright light | a light surface with darker state colours (every text pair 5.3:1 or more), heavier type, firm edges |
| NIGHT | dark rooms | lower luminance and saturation for text, information and `ok`; warning and fault keep their colour |
| FOCUS | during a fault | the headline, the areas with a warning or a fault, the next step and what it touches. Calm areas, the map and the unknown list wait. A warning or a fault is never hidden |
| WALL | a wall or a desk across the room | 125% type, no side rail, the four areas and the map |

The mode and the view are held in memory for the page; nothing is stored.

## Touch

Sizes and layout come from the [measurement on the pilot machine](field-touch-measurement.md)
(devicePixelRatio 1.76, viewport 1087 × 563 CSS px, gloved taps up to 8.8 mm off
centre):

- primary targets (area tiles, the next step's button) 20 mm, 100 CSS px; other
  controls, and since 2026-12-12 the rail's rows, 12 mm, 60 CSS px, 15 CSS px apart;
- no text under 14 CSS px;
- the six screens in a left rail; six rows of 100 px no longer fit a 563 px
  viewport, so the rows are 60 px (as on the field console); a bottom bar would
  leave too little;
- the touch layout applies when the browser reports a coarse pointer **or** the
  device has touch points: the pilot's Firefox reports no coarse pointer;
- nothing depends on hover: hover only changes an edge colour.

## Adoption of the concept

| Element | In this design | Why, or what it needs |
| --- | --- | --- |
| Mission- and service-centric COP | yes, on INTEGRATED | |
| Service dependency map at the centre | the product's structure with observed unit states | observed dependencies between services need a data source and an ADR |
| SOC and NOC independent | kept | |
| Unified incident management | no | NOC has no incidents yet; later |
| Correlation timeline (drag to look back) | no | the read model holds the latest snapshot only; history needs a data path and an ADR |
| Anomaly-first visuals | yes | |
| AI decision support | the deterministic guidance stays; MODEL NOT PROVIDED | this build has no AI provider (ADR-0016); M.I.O. returns after first light (ADR-0015) |
| Touch drill-down | yes, by tap; every gesture has a button | pinch has nothing to zoom while the map fits the screen |
| Palette | adopted | |
| Wallboard | WALL mode | |
| Two layers (field and analyst) | yes | |

Not built, by the rules above: fictitious healthy values, a route-switch
button, a sustainment score.

## Evaluation targets (provisional)

These are design targets for a later evaluation. Nothing below has been
measured.

| Item | Target |
| --- | --- |
| Notice a fault | within 3 s |
| Name the affected service | within 10 s |
| Know the next check | within 5 s |
| Reach a detail | within 2 taps |
| State identification accuracy | 95% or more |
| Representative task completion by non-specialists | 95% or more |
| Dangerous mis-operation | 0 |
| SUS | 80 or more |
| Accessibility | WCAG 2.2 AA |
| Offline use | every basic screen (already: no external resource) |

## Not yet done

- The field view of SOC, NOC, SUSTAINMENT and RECOVERY beyond folding their
  detail views away.
- Touch, gloves, outdoor light and the night mode on the pilot machine.
- Operator evaluation against the targets above.

## Since 2026-12-12: the field console's display

The INTEGRATED screen is now called ダッシュボード and is the first of six
screens (ダッシュボード, SOC, NOC, 連携ループ, 持続, 復旧). Its field view reads:
the verdict, an urgent next step (a routine one moves below the details), the
four areas, and the linked-loop picture whose parts are counted in the verdict.
The service map moved to the detail view. The page no longer carries a
read-only badge. What was ported and what was left out, with reasons, is in
[operator-ui.md](../operator-ui.md#aligned-with-the-field-consoles-display-2026-12-12).

