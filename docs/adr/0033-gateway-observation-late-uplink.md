# ADR-0033 · Gateway observation and an uplink that comes up late

Status: **accepted (2026-12-13)**. Part 1 is implemented in the same pull
request because it stays inside [ADR-0017](0017-live-observation-withdrawal.md)
and [ADR-0018](0018-gateway-observation.md). For Part 2 the owner kept
today's rule (option A); see [Owner decisions](#owner-decisions-2026-12-13).
Nothing here has run on the pilot yet.

## Context

On the pilot on 2026-12-12 the upstream Wi-Fi station (the signed WAN) failed
its first DHCP lease at boot and NetworkManager reconnected it a few seconds
later. The gateway watcher saw the WAN lose its lower-layer state and exited
with `observation_identity_changed`. `azazel-edge-gateway.service` and the
gateway source are bound to it, so both stopped. A manual start was then
refused with "Observation watch refused a same-boot restart." Gateway
observation stayed off until the next reboot although the uplink was back
within seconds. From the journal alone we cannot tell whether the drop came
before or after the watcher's first READY (unknown).

The behaviour follows the accepted rules:

- ADR-0017: "A matching link deletion, mismatch, ambiguity, incomplete
  result, or loss of event continuity closes the epoch. The watcher never
  reopens it in that kernel boot. It records a boot-local attempt before
  reading the credential, so a crash or same-boot restart cannot hide a lost
  event or authorize a replacement. Reappearance under the same name, path,
  or exact identity does not reopen the epoch."
- ADR-0018: "A lost or replaced required device or a changed bridge
  withdraws the affected observation scope. Restoring the cable does not
  reopen that boot's withdrawn scope."
- The watcher requires `IFF_UP` and `IFF_LOWER_UP` on the WAN in every link
  event (`check_events`), and `read_gateway_topology` requires carrier on the
  WAN. The unit test `test_gateway_link_events_latch_rapid_topology_drift`
  pins a WAN carrier drop and return as a withdrawal.

So the same-boot refusal is deliberate. It stops a restart from hiding a lost
event and stops a later start from binding a different device or link
instance under the old grant. It also means a single upstream flap at boot
costs the whole boot.

## Part 1 (implemented): settle before the first READY

Before the watcher opens an epoch it now waits for the signed paths to hold
the gateway topology without a break for 5 seconds, with a 20-second limit
inside the unit's existing 30-second startup budget. While it waits:

- the boot-local attempt is still recorded first, so a restart is still
  refused;
- the signed identities are resolved once and must match on every poll, with
  the same link instances; a mismatch, ambiguity, different instance or a
  deleted signed link refuses at once, as before;
- only a topology that is not complete yet (no carrier on the WAN, bridge not
  ready) is retried, and a return to the same signed path restarts the count;
- nothing is admitted: no acquisition epoch, no READY, no positive snapshot.

After the first READY nothing changes. Any drift, including a WAN carrier
drop, withdraws for the rest of the boot.

Why this needs no new decision: ADR-0017 gives the watcher a 30-second
startup budget "for the installed entrypoint checks and first observation".
Before READY there is no epoch to close and no observation to reopen. The
wait cannot bind a path other than the signed one.

Its limit: if NetworkManager drops the station after READY (for example a
DHCP timeout that ends after the 5-second settle), the boot is still lost.
That is Part 2.

`az-decoy-shape` gets the same kind of bounded wait: `no_default_route` and
`wan_has_no_ipv4` are retried for up to 15 seconds before it refuses, and
nothing is put on the host until the WAN is found. Every other refusal is
immediate. This adds no authority and changes no rule of
[ADR-0029](0029-edge-directed-decoy.md).

## Part 2 (owner decision): a WAN carrier drop after READY

Gateway capture is on `br0`, the protected side. Losing the upstream's carrier
does not change which traffic the source sees on the bridge. The device, its
identity and its link instance remain. Options:

- **A. Keep today's rule.** Any WAN carrier drop withdraws for the boot.
  Recovery is a reboot. Simplest to reason about, and an upstream flap
  (including one an attacker near the upstream AP can cause by
  deauthentication) turns observation off.
- **B. WAN carrier is not a withdrawal.** After READY, withdraw only on
  deletion of a signed link, an identity or instance change, a bridge change,
  the WAN joining a bridge, or the WAN leaving station mode. A carrier drop on
  the WAN is shown in status (NOC already shows it) and observation stays on.
  The protected Ethernet port keeps its carrier rule.
- **C. Bounded grace.** As B, but if the WAN has no carrier for longer than a
  fixed time (for example 60 seconds) the scope withdraws as today.

Under B or C an attacker who can flap the upstream cannot bind observation to
a different path: identity, instance and bridge checks are unchanged and
same-boot restart stays refused. What they lose is the ability to switch
observation off by flapping the uplink (with A they keep it).

## Questions for the owner

1. Part 2: A, B or C? If C, what grace time?
2. Should the pre-READY wait (Part 1) also require the WAN to hold an IPv4
   address or default route, so READY comes only after the first lease? That
   is a new admission condition and would need a longer startup budget than
   30 seconds when DHCP is slow.
3. Should the signed WAN that is not enumerated yet at boot (a USB adapter
   that appears late) also be waited for before READY? Today an absent signed
   identity refuses at once; Part 1 keeps that.
4. Is a reboot the intended recovery after a withdrawal? If not, a
   recorded, operator-approved way back in the same boot would need its own
   decision; this proposal does not add one.

## Owner decisions (2026-12-13)

The owner accepted every recommendation.

1. Part 2: **A**. A WAN carrier drop after READY still withdraws gateway
   observation for the boot. B or C may be reconsidered after first light,
   with measurements of real uplink drops on the pilot.
2. The pre-READY wait does **not** require an IPv4 address or a default
   route on the WAN. The startup budget stays as it is.
3. A signed WAN that is not enumerated at boot is **not** waited for. An
   absent signed identity still refuses at once.
4. A reboot **is** the intended recovery after a withdrawal. No same-boot way
   back is added.
