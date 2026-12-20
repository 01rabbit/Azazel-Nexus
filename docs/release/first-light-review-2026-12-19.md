# First light follow-up and alpha readiness, 19 December 2026

Decision: keep deployment and release on hold. This record separates observed
host uptime, successful checks in disposable environments and release acceptance.
It does not change the [release criteria](v0.10.0-alpha.1.md).

## Pilot endurance

The fixed 12-hour review window ended on 19 December at 09:35 JST.
The host had already been up for 28 h 18 min 08 s. At the cutoff it had
accumulated **40 h 18 min 08 s** (145,088 s, 83.96% of a 48-hour reference).
The window is included once. Neither a new boot nor a recorded suspend
interrupted it. This is host endurance only.

Three gateway observation units entered failed state together after
21 h 14 min 07 s from their activation. Their interruption covered the entire
review window and had lasted **19 h 02 min 49 s** by cutoff. The observation
status was not ready. See #652. A separate AP firmware issue (#644) and
client discovery limitations (#645) remain open questions for hardware tests.

The UI, intake, audit, explanation, Knowledge Lite and M.I.O. daemons were
active at inspection with activation times predating the window. The audit
status reported a verified chain. Neither daemon uptime nor that snapshot
proves that a new incident, advice or audit entry was produced during the window.

The installed build stamp differed from the candidate baseline. Credit **zero**
of these 12 hours to formal R5. Record the outage even though this was outside
the candidate run. A later uptime milestone cannot retroactively clear it.

### Follow-up at the 48-hour host milestone

At the 19 December 17:17 JST follow-up, the kernel uptime counter read
172,854 whole seconds (**48 h 00 min 54 s**). The boot time was unchanged
and no kernel suspend entry or exit was recorded in the boot journal.
This supersedes the earlier projection for host uptime only.

The three observation units were still failed. At the follow-up wall-clock
sample their interruption had lasted **26 h 45 min 36 s**. No later unit
journal events were found for them. The installed build stamp was unchanged.
The UI, AP service, WAN sensor, advice and audit daemons reported active.
The audit status reported a verified chain and no warning at that instant.
This snapshot cannot prove client access or continuity from an independently
retained earlier head. **No time is credited to R5.**

## Replacement candidate review (historical snapshot before #662 merged)

The owner requested preparation of a web-only replacement and fresh R2
onward evidence. [Draft #662](https://github.com/01rabbit/Azazel-Nexus/pull/662)
at 09974d2e integrates the reviewed source snapshots from #654 through #661.
The later endurance report stays outside the tested tree. The OS baseline
is proposed. Edge #676 is separate and is not in the pinned artifact.

- [Candidate verification](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7859452313)
  reported 15,400 passes, 233 skips and no failures, 79 independent probes of preflight behavior and
  72 browser captures. These results follow the earlier environment diagnosis.
- [Four-hour UI run](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7862609269)
  recorded 2,869 polls over 14,401 s, with a maximum gap of 5.19 s.
  No page error or crash occurred. Heap telemetry lacked sufficient precision.
- [State review](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7860768761)
  covered three code revisions and three sets of fixtures. Six combinations passed initially. The three using
  8da8568d fixtures passed on rerun. Each reported 2,128 passes and 41 skips.
  One initial failure did not recur. Retain a separately protected audit head and sequence before each
  restart and verify that prefix after recovery. Full hardware recovery,
  ownership, power-loss behavior and encrypted state remain unverified.

## Release ledger

| Gate | Evidence | Remaining acceptance |
| --- | --- | --- |
| R1 | #646 set the package versions to 0.10.0a1. Candidate baseline 8da8568d includes #646–#650. | Reconfirm both installed versions after R3. |
| R2 | #650 documents dedicated external signing. Synthetic-key interoperability was reported. | Confirm owner trust, actual artifact, detached signature, digest and commit together. |
| R3 | #649 documents in-place upgrade. #656 separates runtime/configuration and persistent state with LUKS2 as an external prerequisite. | Verify real mount boundaries, read-only reopen, selective recovery, upgrade and build identity. Preserve monotonic state and audit. |
| R4 | The first trial produced no qualifying alert. Detection through audit remains unverified. Coarse counters cannot establish a peak over a shorter window. | Correlate one incident through detection, decision, intake, explanation, UI and a new audit record. Check M.I.O. handoff, advice, display and inference mode separately. |
| R5 | Host endurance above is pre-candidate evidence. | Run the same candidate as R2 and R3 for 48 qualifying hours. Exclude planned downtime and recheck grants, services, ready observation and audit continuity after each approved restart. Record unexpected stops or withdrawal as failures. |
| R6 | #647 covers known limitations and #648 supplies draft release notes. | Publish actual results only after acceptance. No tag or release is authorized here. |

## Review branches and independent checks

- #654 and 01rabbit/Azazel-Edge#676 address #653 and Edge #675. Nexus
  withdraws invalid evidence between full samples. Edge can veto new actions
  and renewals on protected ports. The offline model has 55 checks. The
  independent Edge suite reported 252 passes. Neither proves a live path.
- #655 presents gateway and AP health without reauthorization. Thirteen
  synthetic cases passed. Combined rendering addressed narrow-screen overflow.
- #656 at 90affe8b passed 185 synthetic tests each as an unprivileged user
  and isolated root, including streaming and layout checks. [R3 verification](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7844968866).
- #657 at 33313a2d pins synthetic ELF architecture and host resources.
  The corrected replay passed 50 idle and 50 loaded repetitions. The separate
  refusal race fix in #654 preserves rejection counts and existing evidence.
- [Combined disposable copy](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7855025191)
  used 4c8a5737, b9b7ae1d and 33313a2d. 15,347 passed, 233 skipped,
  six installer cases failed because the image lacked the required
  `/usr/bin/python3`. The arm64 profile line was informational. All six passed
  in a targeted rerun with the interpreter available in a disposable image.
  See the [independent review](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7857936397).
  This run preceded the final three offline test additions. No integrated
  commit was merged. Rerun on the actual integration tree.

| Synthetic run | Revision | Observations |
| --- | --- | --- |
| [UI, 28,802 s](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7854151829) | e409bc0f | 5,739 polls, maximum gap 5.10 s |
| [Combined UI, 14,403 s](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7855095352) | f77ba36e with gateway UI b9b7ae1d | 2,871 polls, maximum gap 5.11 s |
| [Evidence publisher, 5,100 s](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7856979528) | 4c8a5737 | 27 injected transitions, maximum observed withdrawal 2.0 s, no intermediate writes |
| [PID handover, 560 s](https://github.com/01rabbit/Azazel-Nexus/issues/651#issuecomment-7857242369) | 563a40d6 | Synchronized expectations resolved five harness miscounts. Unseparated replacements remained ineligible. |

The UI runs overlap. Do not add their durations. Renderer measurements
stabilized during observation, while Python and driver memory increased.
No latency guarantee or long-term leak exclusion follows from these samples.

## Deployment blockers

Require trusted independent management evidence bound to the proposed scope
and generation, independent WAN containment, reconciliation of existing
leases after target loss and a demonstration that unrelated defense continues.
An unscoped hold can suppress needed protection. Preserve management declarations.
Check both an existing session and a new pinned session in an approved trial.
Keep operational identifiers, raw logs and secret material outside this record.
