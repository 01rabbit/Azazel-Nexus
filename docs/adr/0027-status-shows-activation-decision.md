# ADR-0027 · Status shows why this boot's activation pass withheld

Status: **proposed (2026-12-12).** Awaiting the owner's answers below.
Nothing here is implemented. It answers item 2 of
[#553](https://github.com/01rabbit/Azazel-Nexus/issues/553).

## Context

The activation pass records each decision in the activation ledger,
`/var/lib/azazel/state/activation.jsonl`. Each withheld unit gets an
`activation.unit_withheld` row, and the pass ends with an
`activation.inputs_incomplete` row. That row carries
`missing_producers` and `observed_inputs.node_health_findings`, which holds
one fixed label per health check. The ledger is `0600 root:root`.

`azazel-nexus status` does not read that ledger. What it knows about
activation comes from `units-status/v2`, which
[ADR-0025](0025-granted-units-start-after-withholding-boot.md) extended with
the grant markers under `/run/azazel-activation/granted/`. It can therefore
say which units were granted, and that a granted unit did not start. It
cannot say that a pass withheld, or why.

This was observed on the pilot machine on 2026-12-12, during acceptance
test 6 of ADR-0025. The commissioning mount timeout was set below the
measured minimum, and the boot's pass withheld every unit:

- The journal had one line: `granted=0, withheld=12,
  reasons=health_not_established`.
- The ledger had the cause: `commissioning_mount_timeout: failed` in
  `node_health_findings`.
- Status, run as root, showed no activation decision and no reason.

An operator who reads status alone sees units that are not running and no
explanation. Finding the cause takes root and a hand reading of the ledger.
The journal line names the reason class but not the failed check.

## Decision

**The pass writes a per-boot summary of its decision beside the grant
markers.** After the pass has appended its `activation.inputs_incomplete`
record, the controller writes one file, `/run/azazel-activation/last-pass`.
It is written the way the markers are: root-owned, one link, through a
temporary name and a rename, so a reader sees either the old file or the new
one. A later pass in the same boot replaces it. Because it lives under
`/run`, no earlier boot's summary can be read as this boot's.

The summary holds fixed labels only, by allowlist:

- schema (`azazel-nexus/activation-pass/v1`), boot id, `occurred_at`,
  generation;
- the granted units, and each withheld unit with its reason label (the part
  of the ledger's reason before the colon, for example
  `health_not_established`);
- `missing_producers`;
- the names of the health checks whose finding is not `ok`;
- the ledger sequence number of the `activation.inputs_incomplete` record,
  so an operator can go from the summary to the authoritative row.

It holds no digest, path, account, key id, free text or exception text.

**The ledger stays the record; the summary is a copy for reading.** The
summary is written only after the ledger record exists. A pass that fails
to write it changes nothing it granted or withheld; the controller logs the
failure and goes on. A pass that never reaches its record (it narrows
instead) writes no summary.

**`az-units-observe` carries the summary into the units snapshot.** It
already reads the markers as `azprobe`. It reads the summary the same way:
it refuses a file whose owner, mode or link count differs from what the
controller writes, or whose content falls outside the allowlist. It copies
the summary into the next version of the units snapshot, and into that
snapshot's UI copy. A summary from another boot id is reported as
`stale`, not shown as current.

**Status and the UI show the decision as observed.** The `services`
section gains a line for the last pass of this boot, for example:

```text
activation pass (this boot, 23:32:27Z, ledger #1234): granted 0, withheld 12
    withheld for health_not_established: health check failed: commissioning_mount_timeout
```

If there is no summary, status says which case applies: no pass recorded
in this boot, the summary was refused, or it was stale. It never infers a
decision from unit states.

## Authority boundary

Unchanged. The controller already writes under `/run/azazel-activation/`;
the summary gives it no new verb and no new place outside that directory.
`az-units-observe` and status read and show. Neither decides, retries a
pass, or changes a unit.

## Alternatives considered

- **Status reads the activation ledger.** Rejected. The ledger is root-only
  and holds digests and accounts. Opening it to operators widens what they
  can read. Verifying its chain at every status call costs up to the 64 MiB
  ledger limit.
- **The controller writes a snapshot leaf under `/var/lib/azazel/run`.**
  That leaf would outlive the boot, so a stale decision could pass for the
  current one, and the controller would gain a write path outside `/run`.
- **A separate reader unit that summarizes the ledger.** It would have to
  run as root to read the ledger, and no unit other than the controller may
  run as root.
- **Tell operators to read the journal.** It needs journal access, it does
  not name the failed check, and the UI cannot show it.

## Risks

- The summary is readable by every local account if its mode is `0644`,
  like the markers. It reveals which health checks failed, for example
  that retired residue is present. Answer 3 below decides this.
- Two copies of one decision can disagree if a write fails partway. The
  ledger sequence number in the summary lets an operator check the copy
  against the record, and status labels the summary as a copy.
- Adding a section to the units snapshot and to the status read model
  changes the golden status text and `tests/vectors/digests.json`. The
  implementation regenerates them and records the reason in the vectors'
  history.

## Owner answers

Not yet given. The questions:

1. Does the controller write the summary to `/run/azazel-activation/` as
   above, with `az-units-observe` carrying it to status and the UI?
2. Does status show the failed health check names and each withheld unit's
   reason, or only the counts and the reason classes?
3. The summary's mode: `0644` like the markers, or readable only by
   `azazel-operator` (then `azprobe` needs that group to read it)?

## Deferred to the implementation PR

1. The exact field names, the size limit and the units snapshot version.
2. Whether the status read model's version changes or the section is added
   within `status-view/4`.
3. The wording of the status and UI lines.

## Acceptance

On the pilot machine, run status as a member of `azazel-operator`, not as
root:

1. With the commissioning mount timeout set below the measured minimum,
   status shows `granted 0`, the reason `health_not_established`, and the
   failed check `commissioning_mount_timeout`. Its ledger sequence number
   matches the boot's `activation.inputs_incomplete` row.
2. After the timeout is restored and the node is rebooted, status shows the
   granted count of the new pass and no withheld health reason.
3. With the controller masked, status says no pass was recorded in this
   boot.
4. A summary replaced by hand with a file of another owner or mode is
   refused, and status says so.
5. The UI shows the same line as status.

Record the ledger rows, the summary file's owner and mode, and the status
text for each case.
