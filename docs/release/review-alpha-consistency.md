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
including the declared artifact digest against the reviewed 0.2.3 gateway pin. Use a simple ASCII artifact name.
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

Exit 1 reports progress while the 172,800-second goal or renewal is pending.
Exit 2 blocks the entire calculation on inconsistent or adverse evidence.
Exit 0 means only that the recorded duration and renewal meet the numeric
criteria. The operator must still verify the underlying records and all gates.
