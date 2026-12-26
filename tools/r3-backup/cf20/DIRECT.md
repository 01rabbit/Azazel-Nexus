# Direct media preparation • review branch

Physical media is disabled. Only the isolated, disposable test adapter is wired.
The image CLI accepts no destination argument. Never attach generated files to
macOS Disk Arbitration. Never direct test scripts at a real host or live storage.

1. Build an empty filesystem in a new private Linux directory on a trusted
   offline Ubuntu 24.04 builder, e2fsprogs 1.47.0. No USB passthrough.
   direct_media.py --builder requires --size (whole disk bytes), --sector
   (512), --limit and --reserve (MiB). Use local private measurements only.
   Require space for the estimated inode tables and journal plus compressed
   output. Check actual space again before transfer. store.txt pins geometry, budget, UUID, raw and compressed SHA-256 and profile plus e2fsprogs version.
   Proposed custody, subject to owner approval: the owner keeps a separate
   passphrase-protected Ed25519 credential on the management Mac, never on
   the builder. Compare store.txt and compressed hashes via an independent
   channel with the private builder record, including the profile, tool
   version, geometry and successful e2fsck checks. The owner signs the exact
   store.txt bytes on the Mac and keeps a separate public pin record. Never repurpose a release or ESP signing key. The disposable
   key in direct_fixture.sh belongs exclusively to synthetic CI.
2. Transfer empty.gz, store.txt, detached store.sig and store-public.pem
   privately. Pin the store public key and statement hash independently.
   Do not move the full sparse store.fs. Keep Mac scratch offline and private
   (0700, new, outside sync, never a backup destination). Bring all five
   approved acquisition inputs and the owner statement, signature and public
   key. Require prior inspection of acquisition init, console and writer as
   in direct_linux.sh. A rescue build or a build-time signature cannot stand in
   for the acquisition owner statement. No production inputs in CI.
3. Use the same geometry and budgets. Supply --sparse, --key, --statement,
   --source, --store-key, --store-pin via independent records. Use an absolute
   --openssl path on the allowlist for OpenSSL 3. The Mac composer needs no
   local ext4 tools. Confirm the resolved OpenSSL binary SHA-256 recorded on line 3 against
   the private tool inventory. Confirm all hashes and private IDs in verified.txt.
   No output is authoritative on failed exit. A sparse file still requires
   processing its logical size. Free block count is preliminary; verify actual
   available blocks after mounting read-only under Linux before acquisition.
4. direct_transfer.transfer streams every byte, never skipping source holes.
   Its CI adapter uses a fresh regular file with nonzero markers, exercises
   disconnect, size, identity and pin failures, and checks the reopened copy. macOS requires F_NOCACHE on that descriptor.
   This tests the file adapter and cannot attest a physical device cache.
   Direct physical use requires separate authorization and a reviewed device
   adapter with independent identity and geometry binding, exclusive host
   ownership and mount veto covering the new layout. Never rely on cached
   readback. Require a full uncached comparison or safe detach and fresh
   read-only verification, including media gates in MEDIA.md. No SSD commands
   are provided by this rehearsal. No raw write approval is implied.
5. On any failure quarantine the entire working directory, preserve private
   evidence, never resume a partial transfer, and start with a fresh directory.
   Remove only separately authorized disposable outputs after identifying
   them and confirming no users. Never remove original signed inputs.
   For recovery use the existing encrypted replica verification and cold
   restore test. Physical extraction still requires an approved separate path.

direct_mac.py provides a descriptor adapter only. It is deliberately not
wired to a CLI. A trusted privileged supervisor must supply the already
exclusively claimed unbuffered descriptor, the reviewed transfer function,
out-of-band pin, and a fresh live monitor reading the private USB hardware
binding, IOKit registry entry, mount state, and guard state. An unchecked
boolean or cached observation is not evidence. No such real-device supervisor
is enabled by this change. The test replaces the binding and flush calls
with mocks and never opens a device. A successful place is provisional.
confirm requires a new read-only session with a changed registry entry,
the same hardware and capacity, and a full digest. It does not replace
independent post-placement GPT, filesystem or boot checks.

## Replica custody and release sequence (review only)

* claim_lab and claim_lab_loss exercise disposable disk images only.
  A DA claim arbitrates cooperating clients. It cannot prevent privileged writes.
  UUID veto covers the original volume only. A new registry entry invalidates
  the entire lease. Require a hardware-bound pre-attachment guard, continuous
  supervision and a separate read-only rebind. Keep the guard until physical
  removal. Uncertain identity, guard death, an unexpected mount or repair,
  loss of claim, sleep or link loss invalidates the session. No automatic retry.
* sparse_lab.from_descriptor expects a pre-opened read-only descriptor under
  that supervisor. No device path entry point exists. Retain verified.txt
  separately with its authenticated digest before acquisition. Reconstruct
  both GPT copies and compare the ext4 UUID. Two matching reads prove copying
  consistency only. Independently authenticate the capture record and generation
  as in FULL-RECOVERY.md. CAP-CLOSED-UNSIGNED alone cannot establish provenance.
* Use private non-synced storage. Before capture, count actual free space,
  APFS allocation and snapshot retention. Do not count purgeable space or
  planned deletions. Obtain owner agreement on backup exclusions and key and
  header custody. A partial or pending file is never evidence of acceptance.
* Keep the sparse container read-only through handoff. No raw mapping into UTM.
  Verify that the guest sees a read-only volume of the correct length and
  compare whole-container hashes before and after the guest. Avoid an import
  that expands holes or creates another full local copy. Confirm host free
  space throughout. Export only the closed vault to an isolated recovery
  workspace with capacity for the vault plus the original length, temporary
  overhead and reserve. The guest test uses Linux loop devices. It does not
  attest UTM, APFS snapshot policy or a private transfer route.
* Require independent current manifest pins, signatures, key and header
  recovery, and an offline restore without access to the primary medium.
  Compare the resulting bytes before testing a separate boot copy.
  No rollback of advancing state. Record exception decisions privately.
* Complete R3 before crediting candidate uptime. Plan R4 and track R5 net
  runtime with restart checks, audit continuity and readiness evidence.
  Reassess the date if 48 active hours plus downtime and review do not fit.
  No authorization for deployment, release or tags follows from lab success.

Run vault_stream, capture_writer, replica_lab and restoration with Linux
Python 3.11+ in the recovery procedure. The hosted Mac fixture separately
uses a recent interpreter for replica_lab. Keep sparse.test as private probe
evidence only. Never import the surrounding working directory as a replica.

## Transport of a captured generation (review)

Do not replace an active audit bundle. After confirmed capture and private
receipt custody, install a separate reviewed bundle including direct_media.py
and sparse_lab.py. Independently verify the source identities and hashes.
Use the Mac's internal encrypted APFS Data volume, a fresh 0700 nonsynced
folder, no snapshots counted as available capacity, and an active independent
USB guard. Keep placement.txt, identity.pin, volume.label and the original
verified.txt private here (0600). Check the pre-capture inventory against the
independent record before composing replica.plan (0600, ASCII, LF):

    cf20-replica/v1
    <independent SHA-256 of verified.txt>
    <approved maximum allocated bytes>
    <free bytes to preserve for other generations and work>

Invoke placement.py replica with two separate arguments, the original
placement pin and the independently retained SHA-256 of replica.plan.
Use the same isolated sudo interpreter as audit. No device argument.
The USB source is opened read-only. Privileges drop before copying.
Two source passes and a local readback are required. Interruptions leave
quarantined files. Never resume or reuse the destination. A matching transfer
only permits offline inspection. Keep the USB detached during independent
verification, use read-only guest attachment without sparse expansion, and
verify the separate receipt, generation, signed closed vault, header and
decrypted full-length digest under FULL-RECOVERY.md before acceptance.

Budget for actual APFS allocated blocks, including allocation overhead,
not just the bytes written. Never extrapolate a fixed ratio from a small
fixture. The first pass counts nonzero copy chunks as a lower bound on
the transfer budget. Account separately for the allocation probe, additional
generations, verifier workspace and possible snapshot retention. During
copy, allocation can grow by more than the latest chunk. A failed check
quarantines the new local copy and does not invalidate the primary.

## Detached receipt and stream check

Use an isolated, trusted Linux guest with Python 3.11+, no primary attached,
no signing keys and no writable shared volumes. Keep the sparse replica as
a read-only regular file at its original length. Verify free space for the
closed encrypted vault plus workspace and reserve. Never expand the sparse
image to fit a guest. Use an empty local 0700 directory with trusted parents,
a fixed system PATH and verified scripts. Use independently recorded
CAP-DOCUMENT and CAP-RAW hex, current generation and internal raw byte count.
The transport digest must be retained separately on the Mac. Run as a
nonprivileged user with read access to the replica.

    python3 -IB "$SRC/offline_replica.py" extract "$DOC" "$GEN" "$RAW_BYTES" "$RAW_HASH" "$IMAGE" "$TRANSPORT_HASH" "$MAX_CLOSED_BYTES"

On error quarantine this directory. Do not sign its contents. On success
independently verify the exact incoming/unsigned.txt bytes and current
generation against both receipts before offline owner signing. Follow
FULL-RECOVERY.md for key and header custody. Only return the approved
public PEM, document and detached signature as authority/pub, doc and sig
under authority. Use the separately approved PEM digest. Verify before
opening the vault, with an independently checked read-only mapping bound
to incoming/full.luks. No key material in command arguments or logs.

    python3 -IB "$SRC/vault_stream.py" verify "$PUB_PIN" "$DOC" "$GEN" incoming/full.luks
    python3 -IB "$SRC/offline_replica.py" stream "$DOC" "$GEN" "$RAW_BYTES" "$RAW_HASH" "$PUB_PIN" "$MAPPING"

Close the mapping after use, including after errors. SIGNED-STREAM-MATCH
only establishes content integrity. Keep the original encrypted replica,
signed evidence and separately protected recovery material. Boot and
full restoration remain separate tests.

### Single offline verification after owner signing

Use only in a dedicated offline Linux recovery guest with the primary
physically absent. Disable swap, core collection, clipboard integration and
VM snapshots. Verify the root-owned code bundle and use trusted paths.
After nonprivileged extraction, stage verified regular files in a fresh
root-owned 0700 guest directory with 0700 incoming and authority subfolders.
No signing key or original device is needed. Recheck the independent
generation and pins. Run from that directory instead of manually opening
a mapping for stream verification:

    /usr/bin/python3 -IB "$SRC/detached_check.py" "$PUB_PIN" "$DOC" "$GEN" "$RAW_BYTES" "$RAW_HASH"

The owner enters the acquisition unlock value only at the hidden guest
prompt. Do not log it or transmit it. The tool authenticates the signed
vault, creates a protected header copy, uses that copy to open the local
vault read-only, verifies the compressed and expanded streams, closes the
mapping and rechecks the signed vault. Keep the header and verification
record under detached-check separately protected from the unlock value.
Verify the header digest again after escrow. A guest-local header alone
does not constitute independent custody. Accept only a zero exit and
DETACHED-STREAM-MATCH. No boot or complete restore is claimed.
On interruption isolate the workspace, check for a remaining mapping and
close it before shutdown. Do not reuse partial results.

### Isolated VirtIO alternative to shared folders

Use only a separate read-only raw virtual drive backed by a host-side
clone of the completed sparse replica. The clone is a transport aid, never
an independent copy. No USB passthrough, primary device, external network,
automount, snapshots or signing keys. Verify the host file identity, length,
allocation, read-only drive settings and digest before and after guest
use. Require an unambiguous host-to-guest mapping, no hotplug, swap or
other users. Never select a drive by its letter alone. Use an empty private
0700 workspace and independently retained transport and acquisition pins.

    python3 -IB "$SRC/virtio_import.py" "$VIRTUAL_STORE" "$STORE_BYTES" "$TRANSPORT_HASH" "$DOC" "$RAW_BYTES" "$RAW_HASH" "$GEN" "$MAX_CLOSED_BYTES"

This replaces only the extract command. Require zero exit and
VIRTUAL-RECEIPT-MATCH-PENDING-SIGNATURE. Errors quarantine the entire workspace.
Continue with the same independent signing, header and detached checks.
The hosted loop trial exercises kernel read-only and digest checks but
cannot establish actual VirtIO driver or host configuration.

### Interrupted unlock or verification

After verifying the signed receipt and encrypted file, the verifier first
checks the owner's input against the vault without creating a mapping.
If the owner cancels input or mistypes the key before this check completes,
no detached-check directory should exist. Only after confirming this,
absence of any outstanding mapping, unchanged inputs and a known input
error, the owner may start the same verifier again. It authenticates
everything anew. No unattended key retries or key files.

Once detached-check exists, even a header without a result is evidence
of a started attempt. Never treat it as successful, remove it, or restart
in that directory. Isolate the workspace, close any remaining mapping,
and prepare a fresh verified workspace from the retained encrypted replica.
Review the cause before another attempt. A valid signed stream result is
not a replacement for checking custody of the header and unlock material.
