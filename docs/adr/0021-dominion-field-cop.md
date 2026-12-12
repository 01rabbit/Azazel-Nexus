# ADR-0021 · DOMINION Field COP

**Proposed** for [#523](https://github.com/01rabbit/Azazel-Nexus/issues/523).
Not accepted. The design and the prototype are in
[field-cop.md](../dominion/field-cop.md).

## Context

DOMINION ([ADR-0019](0019-dominion-operator-console.md)) shows the evidence
and limits behind every state, so that nothing unknown reads as healthy. On
the pilot machine this made the screens long and dense: 3,000 to 10,000
characters per screen, mostly 11 to 13 CSS px text, and no layout for a
touch screen. A Nexus site often has no SOC or NOC analyst; the operator on
site has to read the screen alone.

## Decision (proposed)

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
   ADR-0019. Interactive blue marks what can be pressed; the violet is kept for
   the brand and joint SOC/NOC work.
5. Display modes DAY, NIGHT, FOCUS and WALL over the same design system and
   data. FOCUS never hides a warning or a fault.
6. Touch first under a coarse pointer: controls of at least 56 CSS px, a
   bottom bar for the five screens, no text under 14 CSS px, no hover
   dependence.

Unchanged from ADR-0019: the server, login, session, CSRF, Host check,
headers and CSP; the four static files; `ui-model/1` and the status read
model; the label vocabulary; the handoff; the absence of any action; Edge as
the only decision and enforcement authority.

## Consequences

- Service dependencies, a correlation timeline with history and NOC incident
  management are not shown: each needs a data path and its own ADR first.
- The evaluation targets in the design are provisional until measured with
  operators on the pilot machine.
- The palette test pins the new tokens.
