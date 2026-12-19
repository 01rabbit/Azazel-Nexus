# Boot guard and Edge adapter review (#653)

Uninstalled review assets only. No activation on a pilot. No authority is
given to Nexus, Edge or the UI. Use disposable isolated network namespaces.

## Boot

The proposed OS package maps packaging/review/os-guard/hold.nft to
/etc/azazel-os-guard/hold.nft and the oneshot to the OS system unit directory.
Provision azazel-os-hold as a locked dedicated local system user and group
without login or supplementary groups before boot. Keep the directory and
hold.nft root-owned and non-writable by the service, readable by its group.
Never fall back to root. The oneshot receives CAP_NET_ADMIN only for nft.
Do not place the dependency drop-in on nftables.service itself.
Enable it under sysinit.target in a disposable image. Its only operation is a
single exclusive creation transaction for both local TCP guards. Never flush
the ruleset on stop. Order after the distro firewall. Avoid services that
flush shared tables at startup, shutdown or reload.

Ordering by network-pre.target alone cannot block exposure on failure.
Install require-hold.conf as a drop-in on every actual network provider,
management socket, listener and exposure entry point. Review the dependency
graph for cycles and force a failed boot test before adoption. Prohibit
early networking (including initramfs) and untrusted bridge membership.
Do not assume that br0 proves a role. A trusted topology authority and an
isolated recovery console are prerequisites. No machine-specific installer
or list of approved services is included.

## One-table loss

Both equal-priority input chains enforce the same policy. Return or accept
in one cannot override a drop in the other. Both sets are replaced in one
nft transaction. Deleting either table leaves the other blocking management
while eligible Web entries expire. The next reconciliation restores both
holds and terminates the epoch. A simultaneous ruleset flush, loss of both
tables, malicious privileged writer, bridge compromise or early exposure is
outside this guarantee. Require external isolation for those failures.

## OS authority boundary

Use MirroredNft for both approved reference fingerprints from an independent
namespace. Use mirrored(epoch_policy(...)) for the empty Web reference and
the shipped boot file for HOLD. Supply these hashes to start_from_hold only
after verifying the OS baseline and acquiring exclusive writer ownership.
The OS caller must serialize actual Edge changes, invoke reconcile frequently
enough for the 500 ms leases and withdraw before removing a redirect.
See [controller contract](os-guard-controller-review.md).

EdgeReader consumes the pinned Edge be990ddc v2 ledger in a trusted directory
and a live JSON chain readback. Bind the configured UID independently. Each
OS Approval names the exact task and Flow, including verified local address.
The OS authority callback must authenticate its own Evidence, enforce a fresh
epoch, verify topology, active listener and observation, validate the complete
NAT path and rule precedence, and bound validity. Never use Edge as this
authority. Task IDs and marks reproduce Edge identifiers for correlation only.
The adapter accepts the strict scoped TCP redirect shape and the earliest
of the OS, wall and boot deadlines. Missing or incompatible evidence blocks
renewal. Snapshots are not an atomic kernel/ledger lock. A trusted interlock
with Edge teardown and an independent authority are still required before
activation. No persistent daemon or untrusted request interface is provided.

## Pinned scope

The pinned Edge build admits only IPv4 flow redirects. Reject IPv6 Web
approvals until a separately reviewed Edge build supports them. Both
firewall tables retain IPv6 management protection. Synthetic dual-stack
renderer results do not establish IPv6 Edge support.
