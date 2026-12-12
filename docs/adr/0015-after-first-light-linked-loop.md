# ADR-0015 — After first light: M.I.O. advice, Knowledge, Edge and Deception as one loop

Status: **accepted as direction (2026-12-03), owner decision. The design is
not decided.** Nothing in this ADR is implemented, and it changes nothing in
the [first light](../first-light.md) scope
([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)).
Note (2026-12-12): the Deception part has its design ADR,
[ADR-0029](0029-edge-directed-decoy.md) (accepted, owner decision), which the
owner allowed to be built before first light, off by default.
Note (2026-12-12): the M.I.O. part and the loop's record protocol are
decided in [ADR-0030](0030-linked-loop-fabric-protocol-mio-advice.md)
(accepted 2026-12-12, owner decision).

## Decision

1. **First light keeps its scope.** The pilot machine runs I0–I3 as
   [first-light.md](../first-light.md) defines it: no local model admission,
   no Deception, no external Knowledge node.
2. **The target after first light is a linked loop.** M.I.O. advises,
   Knowledge informs that advice, Azazel-Edge decides and enforces, and
   Deception is part of the loop again. M.I.O. giving advice is a premise of
   the product, not an option: the deterministic handoff and `FAST_ASSESS`
   are its floor, and an on-premises AI model for M.I.O. is part of the
   target.
3. **The earlier implementation is still removed first.** The clean-up
   continues as planned (model fetching, import, admission and local
   inference next, then the external integration broker). The removals and
   the design work for this target go on in parallel.
4. **The new parts are designed again, not restored.** The code on
   `archive/pre-first-light` and in the removal ADRs
   ([ADR-0012](0012-remove-deception.md),
   [ADR-0013](0013-remove-knowledge-context.md),
   [ADR-0014](0014-remove-remote-inference.md), and the one for the model
   path) is history to read, not a starting point to copy back. Each part
   gets its own design ADR before any code; this ADR only fixes the
   direction.

## Who decided, and when

The owner, on 2026-12-03, during the planning of the model-path removal
(PR4 of the clean-up). Asked whether the target after the removals
included an on-premises model for M.I.O., the owner said that M.I.O. giving
advice is a premise, that the old implementation is removed now, and that
M.I.O., Knowledge, Edge and Deception are to work together. Asked to
confirm the scope, the owner chose to keep first light as it is and to
treat the linked loop as the target after it, and to write this direction
down in parallel with the removals.

## What does not change

- **Azazel-Edge's deterministic arbiter is the only decision and enforcement
  authority.** M.I.O. advises, Knowledge informs, Nexus observes, records,
  explains and shows. Neither becomes an authority, or a fallback authority
  when Edge is degraded or absent. Deception, when it comes back, is
  directed by Edge decisions and changes no authority
  ([CONTRIBUTING](../../CONTRIBUTING.md)).
- **The removal rules stay in force until a design ADR replaces them for a
  part.** [AGENTS.md](../../AGENTS.md) "Removed: do not rebuild" still holds
  for Deception, the full-node Context consumer and remote inference; this
  ADR is the owner decision that opens the way, and each part's own ADR is
  where a rebuild is allowed.
- **Older records stay as they are.** Whatever the new design records, the
  records the removed builds wrote are kept and are not shown, as each
  removal ADR says.

## Inputs this target needs from first light

- **HG-05 on the pilot machine** (first light, stage 7): the measured Core
  reserve of an 8 GiB machine is what an on-premises model has to fit in.
  The removed admission code was written before any measurement existed;
  the new design starts from the measurement.
- **The I0–I3 records**: the linked loop extends a loop that has run on the
  target hardware once, not one that has only run in containers.

## Target clarification (2026-12-04)

The standalone target is Edge + M.I.O. (including admitted on-premises AI) + Knowledge Lite + Deception Lite. External full-node connections are optional extensions, not completion prerequisites. #513 defines the preceding model-free First Defense milestone; #190 owns linked-loop completion, #4/#115/#93 its comparative, resource and operator evidence. See the [execution handoff](../temporal-advantage-handoff.md). No change to removal rules, authority, First Light or the requirement for each new design ADR. The exact implementation, model, resource limits and acceptance thresholds remain undecided until their appropriate reviews and measurements.

## Open questions (for the design ADRs)

- **M.I.O. advice.** Which model, run how, on which hardware class; how it
  is admitted and withdrawn; how its advice is bounded, labelled and
  audited; how it relates to `FAST_ASSESS` and the deterministic handoff;
  what the capability states mean once it exists (`local_cognition`,
  `LITE`, `FULL`).
- **Knowledge.** The minimal Knowledge Lite content and bounded advisory interface; whether optional external extension is justified later, with what egress, if any.
- **Deception.** What is deployed, on which interface and isolation, and
  how it is driven by Edge's redirect decisions; what replaces the retired
  loop stage I4 and hardware gate HG-06 (whose identifiers are not reused).
- **The loop.** How the four parts are connected and shown, and what the
  hardware acceptance for the linked loop is.

## Consequences

- The removal PRs keep removing the old implementation, including
  vocabulary the new design may later need (for example the local route and
  `local_cognition`). That is accepted: the new design reintroduces what it
  needs under its own ADR.
- [first-light.md](../first-light.md) points here from its list of what is
  out of scope, so that "out of scope for first light" is not read as
  "abandoned".
