# Offline consistency check for the first 0.10 alpha

Use this optional review tool in a separate disposable checkout, with public
release artifacts on stable local storage. It creates no tag, installs nothing,
and does not need the signing key. Keep the candidate checkout unchanged.

After [the external signature checks](v0.10.0-alpha.1-signing.md), compare
the candidate chosen by the owner, the R3 build stamp, the revision in the R5
record and the intended tag target. Use four independent full commit values.
Do not fill a missing measurement from another field.

```sh
python3 -B tools/release_consistency.py --candidate "$C" --installed "$R3_COMMIT" \
  --soak "$R5_COMMIT" --tag-target "$TAG_TARGET" \
  --bundle "$BUNDLE" --statement "$VERIFIED_STATEMENT"
```

Exit 2 blocks on mismatch. Exit 0 reports consistency only. The checker compares
the exact seven-line statement, bundle digest and filename, reads the first
bounded manifest and requires a clean matching revision, the baseline target,
both alpha wheels and the three gateway Edge entries,
including the declared artifact digest against the candidate 0.2.4 gateway pin.
Require the [handoff checks](gateway-handoff.md) separately. Use a simple ASCII artifact name.
It cannot authenticate a signature, verify the actual Edge payload against that digest,
establish uptime or prove the supplied revisions. Perform the product checks
and [all six release gates](v0.10.0-alpha.1.md) independently. Never count
pre-candidate host uptime or overlapping simulations.

## Counting the R5 run

Run `python3 -B tools/release_soak.py "$C" < reviewed.json` on a separate
review machine. The input is an operator-reviewed summary. Do not commit
live records. Include every interval and retain the source evidence privately.
A missing observation, unexplained time gap, unexpected stop, restart,
withdrawal or AP recurrence requires investigation. Never remove a bad row
to make the total pass. No use of the local clock, hardware or network.

The example below is synthetic partial progress. Use one row per boot,
starting only after all checks are established. Record UTC epoch seconds
as half-open start/end boundaries and whole seconds of verified runtime
from a monotonic clock. Exclude pauses, downtime and revalidation. Use a
consistent local integer alias per boot, never a real identifier.

```json
{
  "schema": "nexus-r5-review/1",
  "renewal": false,
  "intervals": [{
    "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "boot": 1, "reason": "start",
    "start": 100, "end": 3700, "runtime": 3600,
    "audit_start": 10, "audit_end": 11,
    "activation_complete": true, "same_grants": true,
    "services_active": true, "gateway_ready": true,
    "audit_verified": true, "audit_continues": true,
    "no_unplanned_stop": true, "no_withdrawal": true,
    "no_unplanned_restart": true, "no_ap_recurrence": true
  }]
}
```

Use `renewal_reboot` for the next two rows. Each starts after a distinct
planned reboot with a positive excluded gap. Confirm audit continuity from
the preceding sequence, including any intervening entries. Numeric order
alone cannot establish this. Record renewal as true only after the console
renewal and both post-restart checks. The counters never add reboot gaps.

The summary CLI never exits 0. Exit 1 reports `pending` or, even at 172,800
seconds with renewal recorded, `hold`. Exit 2 blocks inconsistent or adverse
input. Do not treat a zero remaining balance as verified runtime.

For offline cross-checks use `tools.release_soak_review.review(record, C,
grants, evidence, monitor=monitor)` with independently verified inputs.
`evidence` contains begin/end snapshots and the prior audit anchor per row.
Require UTC and boot elapsed deltas to match runtime exactly; investigate
clock discrepancies rather than rounding up. Each subsequent inferred boot
must follow the previous end strictly. Quiet audit periods need continuous
monitoring too; a matching tail by itself proves no uptime.

The separate monitor summary binds commit and grants to continuous windows
(boot alias, start, end, valid_until, audit_tail, continuous), an empty
incidents list and the complete ordered reboots list (planned, step,
from_boot, to_boot, boot_utc, plan). Both steps reference one approved plan
digest. `console_receipt` is the plan digest confirmed by the independently
verified console completion record, or null if unavailable. Never infer it
from the plan. Missing monitoring or unconfirmed claimed renewal means `hold`;
malformed or adverse inputs raise ValueError. `pending` is incomplete;
`duration_only` checks arithmetic and consistency only. The library cannot
collect or authenticate records, detect omitted incidents independently,
approve a renewal, start R5 or authorize release. Verify all gates separately.
