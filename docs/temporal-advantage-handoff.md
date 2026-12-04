# Nexus execution handoff — Temporal Advantage

Status: **target contract / work-selection guide**, not hardware evidence. Owner direction is recorded in [Azazel #62](https://github.com/01rabbit/Azazel/issues/62), [#67](https://github.com/01rabbit/Azazel/issues/67), [Nexus #190](https://github.com/01rabbit/Azazel-Nexus/issues/190) and [ADR-0015](adr/0015-after-first-light-linked-loop.md). Read [AGENTS](../AGENTS.md), [CONTRIBUTING](../CONTRIBUTING.md) and [first light](first-light.md) first.

## Objective

Slow the adversary, accelerate the defender, preserve the mission. Do not maximize feature count. Standalone target: Edge + M.I.O. (including admitted on-premises AI) + Knowledge Lite + Deception Lite, with no required external service. Edge alone decides/enforces; Nexus observes, records, explains and shows. M.I.O./Knowledge advise the operator, never feed Edge's decision or exercise authority. Deception is bounded by Edge approval. Retired code stays retired until a distinct new design ADR is approved.

## Select work in this order

| Stage / owner issue | Ready work | Dependency / stop | Evidence / deliverable |
| --- | --- | --- | --- |
| Gateway correction [#511](https://github.com/01rabbit/Azazel-Nexus/issues/511) | Check current PRs, code, runbooks and regression gaps; reconcile gateway vs optional passive capture | No live network activation; do not duplicate existing implementation | Reviewed contract, focused regression, wired/AP acceptance plan |
| Pre-First Light gate [Azazel #83](https://github.com/01rabbit/Azazel/issues/83) | Pin the series scope and candidate artifacts, complete the license audit and final adoption decisions, implement and regression-test approved features | Open audit obligations, adoption decisions or software verification block formal hardware testing | Candidate-bound audit and software evidence, recorded #83 closure |
| First Light [#478](https://github.com/01rabbit/Azazel-Nexus/issues/478), [#242](https://github.com/01rabbit/Azazel-Nexus/issues/242), [#115](https://github.com/01rabbit/Azazel-Nexus/issues/115), [#171](https://github.com/01rabbit/Azazel-Nexus/issues/171), [#17](https://github.com/01rabbit/Azazel-Nexus/issues/17) | Prepare pinned offline artifacts, independent VM rehearsal, acceptance worksheet | Completed #83 start gate and #511 software prerequisites, the owner-ratified [8 GiB pilot](deployment-candidates.md) and approval for physical gates | I0–I3 trace, commissioned gateway, boot/withdrawal evidence, applicable HIL results |
| First Defense [#513](https://github.com/01rabbit/Azazel-Nexus/issues/513) | Design/review only in parallel; verify Edge artifact authority and existing mechanism contracts | Implementation/physical execution after First Light, applicable gates and approval | Bounded action, independent effect/readback, release/recovery, normal-service evidence |
| Linked loop [#190](https://github.com/01rabbit/Azazel-Nexus/issues/190) | Parallel design ADR proposals for M.I.O., Knowledge Lite, Deception Lite and integration | No new runtime until individual ADR approval and applicable prerequisites; HG-05 actual reserve for model design/admission; no restoration | Versioned boundaries, minimal functionality, negative cases, resource budgets, evidence and recovery |
| Comparative validation [#4](https://github.com/01rabbit/Azazel-Nexus/issues/4), [#115](https://github.com/01rabbit/Azazel-Nexus/issues/115), [Azazel #67](https://github.com/01rabbit/Azazel/issues/67) | Prepare experiment manifests and reuse existing analysis tools without altering First Light | Actual feature and authorized lab required for effect claims | Paired comparisons, component ablations, all assigned trials, safety/service/resource gates |
| Independent deployment [#93](https://github.com/01rabbit/Azazel-Nexus/issues/93) | Extend existing preparation checklist and operator task design | Actual device and independent operator for field/human claims | Reproducible install, correct response, recovery and documented deviations |

If the first eligible stage is blocked by hardware or owner approval, document the blocker and work only on an explicitly permitted independent preparation/design slice. Do not reopen deferred issues, increase scope or fill missing measurements with guesses.

## Component acceptance

| Component | Minimum target | Evidence |
| --- | --- | --- |
| Edge | Local deterministic detection, bounded action and recovery | Verified mechanism and service-side objective outcomes |
| Deception Lite | Isolated minimal decoy and observation, authorized by Edge | Additional delay/evidence value; no escape or protected reachability |
| Knowledge Lite | Offline verified, read-only relevant knowledge | Grounded answers and measured investigation-time/accuracy contribution |
| M.I.O. | Model-free floor plus admitted on-premises advice | Correct operator response time, accuracy, unsafe choices, failure fallback |
| Nexus | Standalone four-component loop, audit, UI, recovery | Independent evidence from the [8 GiB pilot](deployment-candidates.md) and added benefit vs simpler equivalent baseline |

Do not force delay if immediate containment wins. Do not promote a candidate if safety, legitimate service, or resource gates fail. An AI response or UI indicator is not proof of effect. Report failure, not-run, missing and censored observations distinctly. Reuse #67 and Edge #393 measurement semantics; no competing metric or harness. Model-free First Defense is not integrated product completion.

## Worker / PR handoff template

- Issue / stage / owner / base SHA / branch:
- Current dependencies and overlapping PRs checked:
- Scoped files / non-goals / permitted work type:
- Contribution to time advantage or necessary safety/service:
- Expected results, acceptance tests, stop and recovery rules:
- Actual commands, outcomes, skipped tests and evidence references:
- Remaining blockers / next eligible action / review needed:

Before writing, coordinate overlapping work in the owning issue. Keep one purpose per PR, preserve signed evidence and existing contracts, and explicitly disclose unresolved contradictions. Run the existing documentation link checker for doc changes and applicable tests for code changes. Never infer NIC roles, manually bypass admission or lease, expose a real network, change hardware or claim physical success without the required evidence and owner authorization.
