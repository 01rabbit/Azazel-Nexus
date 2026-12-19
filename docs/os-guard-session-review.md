# OS authorization and withdrawal review

Review only. No installation, activation, keys or pilot access. The supervisor,
authority and Edge must have separate identities. Keep a single OS writer.
Never use a socket provided by Edge or a Nexus client.

## Session contract

The OS supervisor preconnects a dedicated AF_UNIX SOCK_SEQPACKET client
to a local, independently trusted policy service. The server must itself
accept and reply under one pinned unprivileged account and PID. No socket
activation proxy or FD forwarding. Linux peer credentials at connect and
per-packet credentials must agree. This authenticates the local principal,
not the truth of its assertions. Restrict access to the dedicated UID,
process image and socket directory. Privileged impersonation is out of scope.

The authority must check topology, protected listener and observation,
effective redirect precedence, authorization and the earliest deadline.
For each request echo exactly domain, epoch and fresh nonce, adding evidence
as the JSON representation of Evidence (approvals as a list). Require one
packet, ASCII JSON, no descriptors, at most 32768 bytes and fresh increasing
serials. The approved epoch is unique per session. The controller enforces
CLOCK_BOOTTIME freshness, the live ledger and nft readback and expiry.
There is no new authority service or permissive fallback in this change.

Use Session instead of the raw callback entry point. It brackets ledger
read, live rule comparison and OS update with a nonblocking shared flock
on the existing Edge sidecar. Verify the parent path is stable, local and
trusted. Do not grant access by relaxing Edge file modes. Its owner-only
lock and ledger require an independently approved OS access arrangement.
A busy lock sacrifices availability and restores HOLD.

Route coordinated release through Session.teardown. It terminates this
session, verifies HOLD, checks for an active writer and unlocks before
calling the Edge release path, which acquires its own exclusive lock.
Do not reuse the session on failure. The overlap check is not a reservation.
The pinned Edge sweeper does not call this hook. Independent releases after
publication still require an Edge-side barrier before production use.
No indefinite lock across renewals or delay to mandatory Edge cleanup.

## Independent management containment

The protected-socket.conf drop-in is only for socket units with verified
inherited TCP listeners. It binds them to the protected bridge even if
both nft tables disappear. Check every actual inherited descriptor with
require_protected before admission. Reject additional listeners. Never
apply to WAN decoys, network providers or ordinary service units. Verify
the bridge and service ownership and prevent fallback self-binding.
This cannot protect a second unbound socket, services without activation
support, a compromised bridge or all local listeners. Keep independent
external isolation until every management listener is covered. Preserve
console recovery. Web diversion remains IPv4-only with the pinned Edge.

## Disposable guest acceptance

Use two fresh disposable Linux guests with synthetic devices only. No
pilot or host service changes. Provision the non-login OS account before
initial startup. Use the review hold unit, both table definitions and
dependency drop-ins described in [boot review](os-guard-boot-review.md).
Never attach an external NIC. Verify service dependencies offline first.

1. In the first guest require both HOLD tables before network and protected
   socket activation. Check boot journal monotonic times, real inherited
   binding, protected access and WAN denial with each and both tables gone.
2. In a second guest supply a deliberately invalid guard file. Require failed
   HOLD, no exposed listeners or started dependent network provider. Reject
   ordering cycles. Never perform this fault injection on a live system.
3. Exercise concurrent ledger reads and Edge release, credential mismatch,
   stale replies and lost authority. Confirm no release callback on failed
   HOLD and no new admission on that epoch.

Static systemd verification cannot substitute for the guest boots.

## Staging and recovery requirements

Before activation run check_dropins on the staged unit directory with the
complete approved tuple of socket unit names. Keep the filename
protected-socket.conf as the only entry in each reviewed socket drop-in directory.
The socket template already requires the hold service. Do not duplicate
require-hold.conf there. Check effective merged units separately for overrides,
then verify every inherited descriptor. The staged check alone cannot
prove runtime coverage. A br0-bound socket also rejects loopback. Require a
tested physical console or getty. Localhost SSH is not a recovery mechanism.

When an Edge writer is active, coordinated teardown raises Unsafe after
HOLD and never calls release. Keep this epoch closed. Verify the final
ledger and effective rules independently before considering a new epoch.
