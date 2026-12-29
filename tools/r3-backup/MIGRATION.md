# Edge 0.2.3 to 0.2.4 offline preparation and recovery

Status: partial implementation for #651, based on c6594f5d. R3 is on hold.
The standard installer must continue to refuse an existing legacy policy.

## Prepare the policy in isolation

Use an offline R/S inventory with independently verified provenance, captured
numeric ownership, ACLs and xattrs. Verify the installed Edge package,
issuer, current revocations and recorded floor independently. A historical
floor by itself cannot identify the currently installed binary. The policy
input is the captured Nexus policy; keep its original attributes. The known
legacy bytes come from Nexus 8da8568d, immediately before 079f53f9. A
different 0.2.3 installation can already contain the web-only policy; record
that separately and do not classify it as this legacy transition.

From the checkout, on Linux with procfs and a filesystem supporting
O_TMPFILE, invoke the following in a disposable review environment with
three absolute paths to the private output directory, captured policy, and
validated copy of the floor.

```sh
PYTHONPATH=src python3 tools/r3-backup/migration_policy.py "$stage" "$policy_copy" "$floor_copy"
```

Use an existing mode-0700 output directory in trusted, exclusively controlled
storage. Preparation rejects unknown policy bytes, non-regular or linked
inputs, nonstandard legacy ownership/mode and extra attributes. It writes a
0600 review copy using an unnamed inode, syncs it, publishes it exclusively,
checks the published file and syncs its directory. On interruption, resume
with the same inputs. An existing mismatched output is preserved as evidence
and blocks progress. The prepared file has a review-only name; it cannot
serve as proof of a package exchange or permission to boot.

## Rehearse the complete slot and external policy switch

Use `slot_transition.py` only on a quiescent private copy on Linux. Keep R3
on hold. This command does not inspect a running host, obtain approvals, or
verify the source or freshness of the supplied release and R3 evidence.

Independently authenticate the approved old and new x86_64 gateway packages,
their manifests and signatures. Verify current revocations and approval scope
against the independent R3 checkpoint. From each trusted installed-layout
reference, compute `fingerprint(inventory(path))` using
`azazel_r3_backup_review`. Keep these two digests and the raw SHA-256 of the
authenticated old floor outside the image. Measuring the candidate and using
that measurement as its own reference defeats the comparison.

Prepare the following layout in a private 0700 LAB directory. Use numeric
image ownership (UID 0 inside the rehearsal user namespace). The working
directories must be on one filesystem supporting O_TMPFILE, linkat, fsync
and renameat2. Only the migration process may change the image.

| Path under LAB/image | Required initial content |
| --- | --- |
| opt/azazel/edge-core | Entire 0.2.3 gateway slot |
| opt/azazel/.edge-core-0.2.4-staged | Entire 0.2.4 gateway slot |
| opt/azazel/.edge-slot-journal | Empty, 0700, root-owned directory |
| etc/azazel/decoy/edge-redirect-policy.yaml | Known legacy external policy, root:root 0644 |
| etc/azazel/decoy/.edge-redirect-policy-exchange | Reviewed web-only policy from the preparation step, staged root:root 0644 |
| var/lib/azazel/state/edge-issuer/floor.json | Authenticated old floor, root:root 0644 |
| usr/lib/systemd/system | Reviewed core, gateway and gateway-source unit files |
| etc/systemd/system | Administrative unit directory |

The accepted slot has its archive, manifest, detached signature, bin directory
and executable, config directory and embedded redirect policy. The inventory
covers every name, type, numeric owner/group, mode, extended attribute (including
ACL data) and regular file digest. The tool checks the pinned archive before
parsing it, then compares the manifest's bound component digests with both the
archive members and the installed files. A different layout needs review.

From the checkout, run the same command for the first invocation and for
resumption. The three digest arguments must come from independent evidence.

```sh
PYTHONPATH=src:. python3 tools/r3-backup/slot_transition.py \
    "$LAB" "$OLD_INVENTORY_SHA256" "$NEW_INVENTORY_SHA256" "$OLD_FLOOR_SHA256"
```

| Durable record | Canonical Edge executable | External policy | What has happened |
| --- | --- | --- | --- |
| prepared | Old | Old | All three unit drop-ins and both input trees have been synced. The systemd assertion holds the three services. |
| slot-withdrawn | Absent | Old | The original directory is retained at opt/azazel/.edge-core-0.2.3-retained. |
| policy-exchanged | Absent | New | Atomic exchange retains the old policy inode at the staging name. |
| slot-promoted | New | New | The complete replacement slot is in place and verified. The migration-specific assertion can now pass. |

Each rename is within one directory. The tool syncs the parent and verifies
the entire observed layout before linking the next immutable journal record
and syncing its directory. Records bind the two reference inventories, floor
and pins. A process interrupted after rename can be one operation ahead of
the durable record. Resumption checks that exact combination, repeats the
directory sync and finishes the pending record. Any other combination,
changed evidence, missing gate, journal gap, or concurrent invocation stops.
Preserve all records, both policy inodes and the retained old slot.

Use the same arguments with `--check-only` for a read-only verdict. Exit 0
means the final rehearsal layout and complete journal match. Exit 1 means a
recognized incomplete state. Exit 2 reports a refusal. The check is performed
offline before any authenticated activation advances the floor. A later floor
closes this rehearsal path; use the separately reviewed forward repair.

All three reviewed ExecStart paths use the canonical binary. The tool checks
their vendor unit bytes and rejects unreviewed overriding fragments or drop-ins
in the Debian system lookup paths. It adds an AssertPathExists on the final
record and preserves existing grants, masks and OS guard dependencies.
The assertion checks marker existence; the offline verifier checks record
contents and slot identities. Existing services outside those three, generator
output at a future boot, initramfs, external enforce units and already-running
processes require independent quiescence and boot evidence. Maintain physical
isolation and the release hold. Check protected administrative SSH, then
repeat the standard installer's policy gate before venv changes, before
install and after install in the separately authorized deployment procedure.

## Recovery evidence

Keep backup, immediately-before-recovery and after-recovery audit observations
in independently held storage. Retain the stream and its trusted verification
result for each point. For the C-prime review adapter, pass independently held
(sequence, event hash) pairs keyed by checkpoint name, plus each observation's
authenticated ranks and set of revoked identifiers. A tail copied from the same
stream during review cannot establish independence.

Check the first two heads and the verified audit prefix before considering R.
Any changed trust rank, revocation set or issuer floor blocks old R. Reconcile
the cause offline. An advanced floor permits only forward repair. Keep S,
including trust, activation and audit state, out of the restore write set.
Use all three heads, stream-prefix continuity, monotonic ranks and retained
revocations for the final review. The review adapter performs no restore.
Discovery and authentication of these observations and a forward-repair
executor remain outside the adapter.

Exercise cold boot with a mixed slot, power cuts at each promotion boundary,
administrative SSH, real lease withdrawal and the independently specified
four-table readback before a hardware decision. This checkout defines three
OS management tables. A symmetric boundary/mirror rule change alone does
not establish authorization by Edge.
