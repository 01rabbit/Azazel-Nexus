# ADR-0025 · Granted units start in the boot after a withholding pass

Status: **Proposed (2026-12-11).** Design only. Nothing here is implemented.
The owner answered the open questions on 2026-12-11 (recorded below); the
ADR itself is not yet accepted.
The defect it answers was observed on the pilot machine with the prototype
branch `proto/field-console-netroles` installed; the activation path involved
is `main`'s, unchanged by that branch.

## Context

The activation controller masks with `MaskUnitFiles(runtime=false)`
(`runtime/src/azazel_nexus_runtime/systemd_bus.py`), so a mask is a link to
`/dev/null` under `/etc/systemd/system` and survives a reboot. A pass that
withholds therefore leaves every grantable unit masked for the next boot.

At the next boot systemd builds the `multi-user.target` transaction about
nine seconds in. Masked units get no start job then. The pass runs much
later: on the pilot, after the TPM unlock of `azn-commissioning`, at about
60 s. It unmasks, enables and reloads, and the grant markers appear under
`/run/azazel-activation/granted/`. Nothing then starts the units, because the
controller holds no start authority (`activated.py`; the same rule as its
lack of stop authority under [ADR-0013](0013-remove-knowledge-context.md)).
The node reports `granted=7` and runs none of the seven. Each unit shows
`ConditionTimestampMonotonic=0`, meaning no job ever evaluated it.

Observed over eight consecutive boots of the pilot (2026-12-10 to 12-11):

| first pass of the boot | granted units started by the boot |
|---|---|
| `granted=7` after a granting boot (3 boots) | yes, about 1.6 s after the reload |
| `granted=0` (3 boots) | none, as intended |
| `granted=7` right after a `granted=0` boot (2 boots) | **none** |

A withholding boot is not rare. One of the three above withheld only because
the commissioning mount waited 60 s for a TPM unlock that takes 51–60 s on this
machine. The pilot's `/etc/fstab` had `x-systemd.device-timeout=60s`. The
operator runbooks ([activation rehearsal](../hil-runbooks/activation-rehearsal.md),
[commissioning rehearsal](../hil-runbooks/commissioning-rehearsal.md))
specify `300s`. With 60 s, a slow unlock withholds one boot and leaves the
following boot idle, and only an operator's manual start or a second reboot
recovers the node.

## Decision (proposed)

**Masks the controller places are runtime masks.** `MaskUnitFiles` is called
with `runtime=true` and `UnmaskUnitFiles` with `runtime=true`, so a mask lives
under `/run/systemd/system` and ends with the boot. Every boot then queues a
start job for each enabled grantable unit. Each job still waits for and is
gated by what holds it today:

- `Requires=` and `After=azazel-activated.service`;
- `ConditionPathExists=/run/azazel-activation/granted/<unit>`. Only a pass
  writes this marker, and the marker lives under `/run`, so no earlier boot's
  grant carries over;
- the preflight mask and the loaded-unit check of #251 H-1
  (`activation_loaded_units.py`). That check already accepts a unit
  that is loaded with a queued job and the rendered guards.

A withheld unit's job finds no marker and is skipped. A granted unit's job
proceeds after the pass's reload. Neither depends on what the previous boot
decided.

**The controller gains no start authority.** The units are started by the
boot transaction, as they are after every granting boot today.

**Status tells "granted, not started" apart from "running".** For each
granted unit with no job evaluated in this boot, the status read model names
the state, not a healthy grant. It records observations only and starts
nothing.

**Older persistent masks are removed by the upgrade, with a record.** The
new controller only places and removes runtime masks, so it cannot lift a
persistent mask an older build left behind; on such a host a granted unit
would never start. The upgrade procedure removes the `/dev/null` links under
`/etc/systemd/system` for the governed units and writes one ledger record
naming each unit it unmasked. It cannot tell such a link from a mask an
operator placed by hand; the operations document says so and tells the
operator to re-mask, after the upgrade, any unit they had masked themselves.

**The commissioning mount timeout is checked, in both places.** `install.sh`
refuses to install, and the health check reports the node unhealthy, when the
commissioning mount's `x-systemd.device-timeout` is below the minimum. The
minimum is derived from the TPM unlock time measured on the machine during
commissioning, recorded with the commissioning evidence, times a margin. The
60-second setting on the pilot was below its measured unlock time of 51–60 s
and below the runbooks' 300 s. Either check would have reported it instead
of letting the node withhold.

## Alternatives considered

- **A start verb for the controller** (`StartUnit` on the granted set).
  Rejected: it widens the most privileged component's authority to fix an
  ordering problem, against least agency, and its failure handling would
  have to roll a start back, which needs the stop authority ADR-0013 removed.
- **A separate starter unit after the controller.** The prototype branch
  added one (`azazel-proto-start-granted.timer`, root shell, two minutes after
  boot) to keep the pilot usable. It moves the start authority described
  above into another root unit, so it is not a design for `main`.
- **Keep persistent masks and document "reboot twice".** Rejected: the node
  would report a grant it does not run. An operator who has not read the
  note believes the loop is up.

## Risks

- A persistent mask also guarded the node when the controller was removed or
  broken. With runtime masks that guard is gone, and the remaining guards
  are `Requires=` on the controller and the per-boot marker. A unit started
  by hand without a pass is still refused by its condition. The loss is one
  layer, not the last one.
- An operator who masked a unit on purpose with a persistent mask keeps it:
  the controller no longer writes or removes persistent masks. The status
  and residue checks must not report an operator's persistent mask as
  the controller's.
- The upgrade's removal of older persistent masks also removes any mask an
  operator placed by hand on a governed unit. It is recorded, and the
  operations document tells the operator to re-apply theirs.
- A measured minimum is only as good as the measurement. A machine whose
  unlock slows later (firmware, TPM state) can fall below it, so the health
  check keeps reporting rather than checking once.

## Owner answers (2026-12-11)

1. Giving up the persistent mask, with the remaining guards above: **yes**.
2. Older persistent masks: **the upgrade removes them and records it**.
3. The timeout check: **in both `install.sh` and the health check**. The
   minimum: **derived from the measured unlock time**, not the fixed runbook
   value.

## Deferred to the implementation PR

1. How the unlock time is measured during commissioning (number of boots,
   which timestamps) and where it is recorded.
2. The margin applied to the measurement, and what applies before a
   measurement exists.
3. The ledger event name and shape for the upgrade's unmask record.

## Acceptance

On the pilot machine:

1. Make one boot withhold (for example by withdrawing the lease), then
   restore it and reboot once. Every granted unit starts with no operator
   action.
2. Every withheld unit stays inactive, and its job is skipped on the
   condition.
3. With the controller disabled, no grantable unit starts.
4. The status read model shows "granted, not started" when a granted unit
   has no job.
5. On a host upgraded from an older build, the persistent masks are gone
   after the upgrade, the ledger names each one, and the next boot starts
   the granted units.
6. With the mount timeout set below the measured minimum, `install.sh`
   refuses and the health check reports it.

Record the boot sequence, the ledger lines and the unit timestamps for each
case.
