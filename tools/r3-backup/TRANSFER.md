# R3 encrypted transfer review

This is an isolated rehearsal for C″. No automatic live collection, block-device
selection, production format command or restore to / is provided. Do not run
lab_fixture.py against operational files. The workflow is disposable only.

## Inputs and trust

Use a separately reviewed list of exact relative roots (one source namespace),
literal symlink targets, and expected socket paths per role. No glob expansion.
Bind approval to the full candidate, inventory, source identity, mount table,
unit plan and authorization period outside the container. Private manifest
contents and per-file hashes must stay inside encrypted storage. Transport
the outer SHA-256 independently through an authenticated owner channel. An
untrusted checksum supplied with a disk does not authorize extraction.

* R includes the selected interpreter environment, entire prior Edge slot,
  policy and attributes, helper and OS files, installation inputs, unit files,
  drop-ins including non-product parents, presets, wants and persistent masks.
  Select configuration here, not in S. Preserve NetworkManager and AP secrets
  only within encrypted storage. Do not infer a unit allowlist from a prefix.
* S includes application state, evidence, journals, monotonic records, enforcement
  state and the separate directory behind the lure alias. Never follow the alias.
  Socket inodes are skipped. Require independent holder/trigger/namespace evidence
  via layout_preflight before accepting the plan. Runtime masks are observations,
  not restore inputs. Prevent activation before a reboot or reload.
* offline preserves previous delivery materials separately. No role includes
  the backing image for the data volume. Commissioning and secrets are pruned,
  not protected by this copy. Verify their independent recovery arrangements.
  Record metadata-only installation changes with the procedure review; exclude
  unrelated children. Check for new files against a before/after installation
  ledger, never delete or overwrite a later operator change.

## Gates outside the transfer adapter

1. Validate independent mount, disk, key custody and free-space evidence first.
   Use a root-only, quiescent, offline source view in a private namespace.
   A second inventory detects drift but cannot protect against competing writers.
   Never derive source authorization from the snapshot itself.
2. Create a fresh exclusive, preallocated image on separately identified storage.
   Bind only that file, confirm loop backing, size and identity, and open LUKS2.
   The CI random key is destroyed with the guest. It is unsuitable for recovery.
   Require separate owner-controlled unlock and recovery verification in production.
3. Capture under a private ext4 mount. Flush and close all layers. Reject partial
   output on failure; never resume into the same directory or export its digest.
   Reopen the original image with read-only loop and mapper, and ext4 ro,noload.
   Check identity and the independent digest. Do not repair a dirty filesystem.
4. Verify all three archives before R extraction. Reject insufficient tmpfs or
   unprotected swap. Use fresh root-only noexec,nosuid,nodev tmpfs; never run
   recovered files or follow their links. Discard the stage on any failure.
   A content comparison does not prove bootability or service health.
5. Stop on drift, missing state evidence, floor or approval regression, lost
   audit prefix, ambiguous NIC roles, missing WAN guard or unsafe policy.
   Before floor advancement an unchanged authenticated floor is necessary but
   insufficient for restoring prior R. After advancement keep Edge 0.2.4.
   Never restore S, SSH diversion or an old authorization. No activation here.

Same OS only. Verify numeric account mappings, commissioning mount dependencies
and any persistent system.control overrides independently. Do not restore
password databases. Missing OS guard files or an incomplete prior Edge slot
stop the rehearsal. An absent guard blocks selective capture. Only independently verified cold preservation can precede fresh guard installation on an eligible isolated W;
never synthesize missing files in production. Loss of the only medium, header
or unlock secret is not recoverable. Independent protected redundancy and
header custody require an owner decision before deployment.

## C″ review scope

Pinned source c6594f5df3f328d6ae2ec34f2d2802d9f456b42b. The legacy multi_root inventory
is a source scan only. transfer.py partitions the CONFIG subtree by exact
synthetic regular-file name before tar creation. Only ui/display.ini goes
to R. Its sibling ui/checkpoint and test stay in S. No directory metadata
from this subtree is restored. Missing, extra and nonregular entries fail.
Commissioning and secrets stay excluded. S and offline must verify but
are never extracted. The private tmpfs stage is the only restore target.

The v2 enrollment binds the candidate and plan digest including FILES.
Never migrate an old signature or infer an approved map from observed files.
The fixture map is not the pilot map. Keep the owner's per-file inventory
private. For selective capture and restore a missing guard, policy mismatch, changed floor or unknown audit
prefix remains a stop condition. No authorization for activation or overwrite.

At capture and restore, reverify both signed records against the requested
plan before any output. BoundVolume alone is not an authorization. The
trusted caller supplies independently pinned public key, record pins and
current epoch. A synthetic enrollment is never valid for live use.
Run tests from repository root with PYTHONPATH=src:tools/r3-backup.
