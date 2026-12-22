# Offline media registration review

This branch is not a live provisioning tool. Keep the release issuer, Edge
issuer and registration authority separate. No production identity is included
and the runner's disposable keys and identifiers must never be reused.

## Trust inputs

1. The owner identifies the dedicated external medium independently. Establish
   a physical inventory and exclude every ancestor of the OS, data, swap,
   commissioning, boot and recovery paths. Reject virtual aliases, multipath,
   missing or duplicated identity, a changed mount or unknown dependencies.
   Carrier is an input from that authenticated inventory, not a hardware probe.
   A USB bridge serial, a signed statement, and a copied UUID alone cannot
   prove physical identity. Never infer externality solely from a device name.
2. Before allocating storage, compare carrier identity with the separate
   approved inventory and the other medium. Use distinct hardware, partition
   and filesystem IDs. No overwrite. Reserve an exclusive regular image and
   check size, allocation, file owner, links and backing device. The reservation
   binds its inode, plan, candidate, copy slot and owner-maintained generation.
   Compare the actual loop backing again immediately before formatting.
3. Use two independently pinned records per medium. The reservation must be
   authenticated before format. The sealed record also covers its parent
   digest, the LUKS UUID, full dm UUID (including stable mapper name) and
   inner ext4 UUID. A renamed mapper requires a new review. Store pins,
   public key and current generation outside the medium. No trust-on-first-use.
   A replacement, inode change or stale generation requires re-enrollment.
4. On every attach, repeat the OS inventory and verify both signatures against
   independent pins before transfer. Never enroll during a restore. The workflow
   tests this with an isolated fixture; transfer.py alone is not authorization.
   Keep the final archive digest separately authenticated as well.
5. Maintain the private per-file mapping outside GitHub. Never copy activation,
   trust or monotonic state back from a historical tar. A missing OS guard
   blocks selective capture and restore. Complete absence can enter the
   cold path for a fresh installation on an eligible W after independent
   preservation. Partial or unknown installations must stop. The older multi-root fixture keeps configuration under S;
   it is not an approved field mapping. Physical enrollment, header custody,
   availability of redundant media and operational recovery remain untested.

## Coverage

The CI creates one ephemeral loop on a hosted guest, uses real inode and
filesystem observations with synthetic carrier identity, signs only generated
fixtures, and discards the private key before capture. Primary/reserve collision
tests are synthetic. No operator keys, physical USB devices or pilot data are
required. Public output must never include the private mapping or media IDs.

identify() parses a trusted lsblk snapshot before allocation. The review
profile requires a single, independently inventoried USB disk with both WWN
and serial and one writable ext4 partition mounted once under /mnt. Unsupported
bridges and absent identifiers stop. Bind the backing file's device and inode
to the verified mount immediately before use. Preexisting approved hardware
and the exclusion set must come from an independent trusted inventory. Neither
the lab nor this parser discovers the system exclusion set automatically.

bind_image checks the mount selection against st_dev and binds the reserved
inode. inspect_volume checks kernel loop status against both values before
accepting the volume and probes ext4 directly. Recheck these at enrollment,
transfer and rehearsal. Keep the separately authenticated current epoch outside
the carrier. check_pair consumes two signed enrollments with one plan and epoch
and rejects cloned encrypted volumes. A pair of signed records is not evidence
that either archive is recoverable. Both physical copies need separate trials.
The lab models a mount using a private directory and synthetic bus metadata.

C″ uses new v2 registrations only. The transfer plan digest binds the exact CONFIG leaf mapping and full source commit. Re-enroll independently after any change.

Both capture and rehearsal require a separate Authority input with the approved
registration public key, current epoch, slot and both pins. Never construct it
from the presented registration. Authenticate it independently before calling.
The test stores synthetic approvals in the same disposable tmpfs as test keys.
This checks substitution at the API, not physical custody or compromised callers.
