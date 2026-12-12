# ADR-0021 · DOMINION Field COP

**Accepted** by the owner on 2026-12-12 for
[#523](https://github.com/01rabbit/Azazel-Nexus/issues/523), on the design and
prototype of PR #535 ([field-cop.md](../dominion/field-cop.md)). The owner's
brand palette (2026-12-12) fills the Field COP's tokens (decision 4).

Amended on 2026-12-12 by [ADR-0028](0028-operator-console-operations.md):
the console may perform the operations that ADR lists, and no other. Its
"no action" stands for everything else.

## Context

DOMINION ([ADR-0019](0019-dominion-operator-console.md)) shows the evidence
and limits behind every state, so that nothing unknown reads as healthy. On
the pilot machine this made the screens long and dense: 3,000 to 10,000
characters per screen, mostly 11 to 13 CSS px text, and no layout for a
touch screen. A Nexus site often has no SOC or NOC analyst; the operator on
site has to read the screen alone.

## Decision

1. The top-level design principle of the console: give a specialist the
   depth to analyse, and give an operator who is not a specialist a screen
   they can run safely without that knowledge.
2. One page with two levels of detail over the same read model: a field view
   (default) and a detail view. Switching changes presentation only, never a
   request or a right.
3. INTEGRATED in the field view answers what is happening, what it touches,
   what is not known and what to check next, around a service map. The map
   shows the product's structure with each unit's observed state and says
   that its lines are not observed dependencies.
4. The owner's Field COP palette (2026-12-09) replaces the eight colours of
   ADR-0019, and the owner's brand palette (2026-12-12: Indigo Navy, Titanium,
   Carbon, Cyan, Amethyst, Hazard) fills its tokens. Cyan marks what can be
   pressed; Amethyst marks the brand and joint SOC/NOC work; the rail is
   Indigo Navy in every mode. Healthy, critical and unknown keep their
   2026-12-09 colours, because the brand palette has no green or red.
5. Display modes DAY, NIGHT, FOCUS and WALL over the same design system and
   data. FOCUS never hides a warning or a fault.
6. Touch first under a coarse pointer: controls of at least 56 CSS px, the
   screens in a left rail of large rows (the pilot's viewport is too short for
   a bottom bar of that height), no text under 14 CSS px, no hover dependence.

Unchanged from ADR-0019: the server, login, session, CSRF, Host check,
headers and CSP; the static files (now six, with the brand mark and logo);
`ui-model/1` and the status read model (its `resources` section is
[ADR-0020](0020-resource-telemetry-at-read.md)'s); the label vocabulary; the handoff; the absence of any action; Edge as
the only decision and enforcement authority.

## Consequences

- Service dependencies, a correlation timeline with history and NOC incident
  management are not shown: each needs a data path and its own ADR first.
- The evaluation targets in the design are provisional until measured with
  operators on the pilot machine.
- The palette test pins the new tokens.
