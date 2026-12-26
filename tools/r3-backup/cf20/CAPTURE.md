# Capture writer review (no field activation)

Separate from rescue init. No automatic run, mount, formatting of devices, overwrite, or production signing. Follow FULL-RECOVERY.md. An offline supervisor must authenticate the current external generation inventory, freeze identities, verify D6, power, sole private namespace, absence of automount and other writers, header/key custody, separate replica/restore budgets and the approved raw length before calling capture in a dedicated process. Linux dev_t numbers are session checks only, never physical authorization. Only a pre-mounted private USB ext4 partition 2 with nodev,nosuid,noexec and a distinct cold read-only whole disk are supported. Keys are new high entropy 32-byte values provided by the supervisor.

The writer counts, bounds and repeats compression in identical input mode. It formats only a new fully allocated LUKS2 file, checks mapping capacity, streams, closes, re-reads and emits unsigned.txt in pending-N. Failure leaves that name unavailable. AWAITING_SIGNATURE is not acceptance. Independently verify raw and ciphertext and escrow the header before external signing. Never promote partial data. Use signed pins and expected generation for replica verification and isolated restore.

CI uses synthetic files to exercise the write engine, separate process restoration and byte comparison. It does not exercise physical authorization, real USB faults, or independent physical loss. No changes to the pinned rescue image.
Mocked sysfs and mount probes exercise capture() without a block device. FAILED is best effort. No pending directory is trusted even if the marker is missing. Failed, incomplete or conflicting states must never be signed.

## Receipt hold (new acquisition builds only)

After closing the encrypted vault, unmounting the store and restoring
read-only state, the acquisition console displays the two receipts until
the operator enters the exact lowercase word done followed by Enter.
Blank or incorrect input repeats the receipts. Record and compare both
64-digit hex strings independently of the backup device. No shutdown
acknowledgment is a signature. Failure, missing receipts or a forced
shutdown must not be reported as a successful backup.

Previously signed media without CAP-RECEIPT-HOLD do not gain this
behavior. Never patch an installed ESP in place or treat an earlier
owner signature as covering a new build. Verify the complete chain of
custody before deploying a new build.

Receipts are printed before CAP-CLOSED-UNSIGNED. Ctrl-D or an interrupt
during the acknowledgment prompt does not count as confirmation. This
applies only after successful unmount and read-only checks. Do not
interrupt capture or detach the drive while it is active.
