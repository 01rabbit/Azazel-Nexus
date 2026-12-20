# OS guard integration review (#653)

This branch is a review of one supervisor path. It changes no installed unit,
privilege or Edge package. The OS owns the inventory and authenticated
channel described in [the session contract](os-guard-session-review.md).

## Service coverage

Provide a complete independently approved TCP management port list, the
expected Endpoint tuple and the inherited listening sockets indexed by
Endpoint. In the OS writer's network namespace, check_listeners compares
actual socket inode, address family and port against two snapshots of
the kernel's IPv4 and IPv6 listening tables. Reject missing or additional
listeners, including duplicate bindings on one port. Check before deployment
and before every authenticated renewal. The supervisor must have access to
the actual listener descriptors. Never relax file or process access to
manufacture this evidence.

The built-in UI accepts only the inherited IPv4 127.0.0.1:8443 socket.
Preserve this exact exception. Never install the br0 drop-in on azazel-ui.socket.
External SSH, a management proxy and declared alternate management endpoints
must all pass the br0 binding test. Cover both families and explicitly
enumerate additional proxies. An ordinary ssh.service that opens its own
socket cannot be admitted this way. Reject an unverified listener even when
both firewall tables currently hide it. Repeat with both tables absent in
an isolated namespace and verify WAN denial, protected SSH and local UI.
An omitted alternate port cannot be discovered as management by TCP state
alone. Verify the independent inventory before relying on this check.

## Autonomous expiry

Use SupervisedSession.serve with an OS stop event. It checks the inventory
before contacting the approver and uses the shared Edge ledger lock during
readback and each atomic grant. Renew at most every 100 ms plus processing
time. Stop the entire epoch conservatively 1250 ms before the earliest
verified deadline. Never reopen a missed window in that session, even on
an extension. This reserves the 500 ms kernel timeout, the 250 ms batch
budget and additional margin. Fail closed on wall/boot offset drift over
50 ms, a lost authority or contention. Re-arm only in a fresh approved epoch.
Avoid blocking Edge cleanup. Use the existing teardown callback for coordinated
early releases.

This is advance withdrawal for normal deadline-driven sweeps. It cannot
guarantee an atomic barrier against uncoordinated early releases, large
clock jumps between samples, suspend, or scheduler stalls. The pinned
Edge binary has no pre-release notification. Require independent isolation
and a reviewed Edge-side interlock before claiming coverage of every path.

## Required guest evidence

Use the two initial boots in [the isolated boot plan](os-guard-session-review.md).
Record actual dependencies, monotonic activation ordering, each table before
exposure, the failure of dependent listeners on malformed input, and the
socket inventory. Distinguish guest evidence from static validation and
pilot evidence. Do not infer live readiness from this review.

## CI scope

The isolated first-boot job uses TCG, no virtual NIC and two distinct
ephemeral Debian guests. The bridge starts empty and only gains an internal veth pair. The distribution
ssh.socket and a synthetic alternate port use the protected socket drop-in.
The normal guest uses Debian sshd and a disposable non-root account.
The synthetic client lives only on an internal bridge with no uplink. Require
a pinned host key, a multiplexed connection and a fresh public-key login
while both tables are absent. The alternate listener remains a stub. A synthetic
loopback socket represents the UI. Check actual port bindings and order with
systemd-networkd, and compare both nft tables against an independent namespace.
An invalid policy must prevent dependent activation. These checks do not
cover ifupdown, initramfs networking, pilot units or a real SSH session.

Only publication retries a busy ledger lock, for a maximum requested wait
of 20 ms. Longer contention stops the session. Coordinated teardown remains
nonblocking. Short waits do not extend the approval deadline.

## Early release boundary

The pinned Edge appends rollback-start evidence before executing a release,
but proceeds even on logging failure. Observe metadata changes to the sibling
rollback audit during renewal and at nominal 10 ms intervals between updates.
Any activity, even for a different lease, terminates this epoch conservatively.
A missing file is allowed before the first event. No contents are trusted.
A stalled worker, unwritten event or immediate release may precede detection.
This is an additional withdrawal trigger, not a synchronous acknowledgement.
Require coordinated teardown for advance withdrawal. Keep uncoordinated
early release outside the deployment claim.
