# C′ rehearsal | x86_64 only, not approved for installation

C (99b6e81cebf7b3898cc3aef6d95cf9817de42bee) and its signed R2 bundle remain historical evidence.
Do not transfer signatures, operational approval, runtime, R4 or R5 results to this revision.
The Edge source is 01rabbit/Azazel-Edge@27a2bedf6c280b6ec0e39e79cc411e0757a1b367. Use the **gateway** capability
build, with all three hashes in tools/check_gateway_handoff.py and the x86_64 pin.
ARM remains outside this release and retains its previous Nexus pin. No key from
the review container is trusted or exported. No production signature is included.

## Release holds

1. Before any installation, review the two repositories together. Freeze the final
   reviewed commits, rebuild from those commits and compare hashes again. The
   wrapper includes source provenance. Require separate owner approval for 0.2.4
   signing, verify the real manifest signature and repeat Nexus R2 including the
   statement signature and independent verification. Never reuse the 0.2.3 signature.
2. Use the three checkpoints and encrypted R/S split in the R3 upgrade procedure.
   Replace its same-Edge assumption with a separately approved migration. Keep all
   pilot data offline. Record OS rules and service dependencies, all external units,
   executable hashes, policy sources, boot identity, approval generation, trust floors,
   audit sequence and independently held head. Record only redacted verdicts externally.
3. Require physical uplink isolation and local console. Verify br0 is exclusively
   protected, never bridged to WAN. Prove the OS guard runs before all address managers,
   SSH, SSH socket, UI and redirect services. Include static.nft alongside hold.nft.
   The static table has separate ownership from lease tables. Guard reload, firewall
   flush, unknown NIC roles or missing independent coverage must keep exposure off.
   The gateway installer includes packaging/os_guard_image.py and the guard
   templates in the bundle. Only a trusted offline image root may be provisioned
   through DESTDIR. A live gateway install requires an existing, booted hold and
   exact kernel readback. New guards must first be staged offline under separate
   authorization. Never pass the running root through DESTDIR. Provisioning is
   idempotent for matching files and refuses drift. Do not boot a partial image.
   No production service enablement is authorized by this review.
4. Quiesce and quarantine the separately installed enforce service, all drop-ins
   and restart sources, including during recovery. An unaccounted process is a stop.
   Verify actual binary, effective policy and protected management paths on every
   reader. Require the packaged policy and Nexus policy to match. Require no SSH
   diversion even with stale external configuration. A missing or invalid policy
   must never fall back to an environment-selected listener. Test only approved
   Web mappings with current separation evidence, allowed leases and withdrawal.
5. Verify backup restoration offline. Stage the full 0.2.4 slot on the same filesystem,
   recheck the signed archive and exact file set, binary and config attributes.
   Require atomic exchange or an independently durable boot inhibit during the
   rename gap. Journal and sync each step. Never start with a missing or mixed slot.
   Preflight against actual trusted revocations and floor, never reset either.
   Recheck policy bytes and attributes before venv, before installer and after.
6. Before restoring R, verify the independent audit prefix and current floor.
   Only the unchanged authenticated old floor permits consideration of an offline
   old R restore. Never restore S, activation records, trust state or enable old SSH
   diversion. After advancement only forward repair is allowed. Recheck all three
   points with recovery_points.review_points. cprime_review consumes normalized
   evidence and cannot discover unreported processes or authorize a restore.
7. No uplink reconnection until protected access, direct WAN denial, reboot ordering,
   Web-only diversion and expiry, gateway ready, unchanged authorization scope and
   audit continuity pass on the actual deployment. Resolve #652 separately.
   Require separate owner decisions for backup, migration, reboot and publication.

## What CI can demonstrate

The isolated kernel test uses synthetic interfaces and listeners with IPv4/IPv6.
The no-NIC guest exercises systemd startup. The offline integration uses a disposable
issuer and the real Edge package. These do not establish physical NIC identity,
live service inventory, persistent OS installation, real policy leases or pilot safety.
