# ADR-0019 · DOMINION operator console

Accepted by the owner on 2026-12-09 for [#523](https://github.com/01rabbit/Azazel-Nexus/issues/523)
(UI-02), on the design and prototype of PR #527 ([design](../dominion/design.md),
[screens](../dominion/screens.md), [migration](../dominion/migration.md)).

Renamed on 2026-12-12 at the owner's direction: the console was named
OBSIDIAN when it was accepted and is now DOMINION, the codename in the
README. The name, the file and the design documents' directory
(`docs/obsidian/` to `docs/dominion/`) changed; the decision did not.

Amended on 2026-12-12 by [ADR-0028](0028-operator-console-operations.md):
the console may perform the operations that ADR lists, and no other. Its
"no action" stands for everything else.

## Decision

The read-only operator UI is replaced in presentation by DOMINION: five screens
(INTEGRATED, SOC, NOC, SUSTAINMENT, RECOVERY), SOC and NOC adjacent and
coequal, the owner's eight-colour palette with the derived tokens recorded in
the design, the incident table as SOC's default, and the former Knowledge and
details screens folded into detail views of the screen each card belongs to.

What does not change: the server (`ui_serve`), its login, session, CSRF, Host
check, headers and CSP; the four static files and five routes; the
`ui-model/1` document and the status read model; the label vocabulary and the
rule that only `ok` words are green; the handoff mechanism; the unit and its
account. The console still has no action. Edge remains the only decision and
enforcement authority, M.I.O. advises, and CORE, LITE and FULL remain
capability states.

## Consequences

- Fields the read model does not carry (power, pressure, temperature,
  mission-service health, reachability, interface roles) are shown as not
  measured or unknown. Adding any of them is separate work with its own
  decision (UI-04 needs a design ADR and a security review first).
- The tests that pinned the earlier six screens (tab ids, the layout toggle's
  wording, two card titles) are updated; their substance is kept.
- First Light (#478) is unchanged: the pinned candidate keeps the UI it was
  pinned with. Putting this UI on a pilot node is a separate, approved step.
- Rollback is reverting the adoption commit; no data, schema or unit changes.
