# C′ rehearsal | x86_64 only, not approved for installation

C (99b6e81cebf7b3898cc3aef6d95cf9817de42bee) and its signed R2 bundle remain historical evidence.
Do not transfer signatures, operational approval, runtime, R4 or R5 results to this revision.
The Edge source is 01rabbit/Azazel-Edge@b0a7346a8e5696b446107173dc96df9a5812deef. Use the **gateway** capability
build, with all three hashes in tools/check_gateway_handoff.py and the x86_64 pin.
ARM gateway packaging remains disabled without its own reviewed payload digest. No key from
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
live service inventory, persistent pilot installation or pilot safety.

## OS boundary and recovery

The OS owner provisions /etc/azazel-os-guard/roles.json from independently
approved topology before connecting bridge ports. This root-owned JSON object
maps exact interface names to protected or wan. Empty inventory admits only an
empty bridge. Unknown bridge members, a WAN member or malformed evidence
must stop activation. Keep real role inventories out of version control.
A name alone does not establish physical role; verify the signed interface
assignment and absence of alternate configuration managers independently.

The hold service loads a single nft transaction. Its systemd drop-ins bind
management and network units to the supervisor. Managed nftables reload and
manual restart are disabled on this image. Unauthorized ruleset removal is a
fault: the monitor attempts recontainment and exits to stop bound units.
Detection is asynchronous. A privileged flush can create a gap until detection.
Do not reconnect an uplink if another writer can flush the ruleset or change
topology. A live install only verifies existing guard files and active rules.
Preflight the closed hold state with no Web leases. Do not enable old enforce
units, inject synthetic authorizations or enable an OS lease publisher on the pilot.

The kernel test covers dual-stack hold and lease expiry with simulated policy
inputs. The v2 ledger reader path uses IPv4, real NAT readback and synthetic
ownership records. The two layers are separate from the Edge netns lab.
No production Web approvals are created by these tests.
