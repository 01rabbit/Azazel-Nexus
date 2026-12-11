# ADR-0026 · A gateway with no protected Ethernet port

Status: **proposed (2026-12-11).** Owner request, not yet decided. Nothing
here is implemented; implementation is a separate PR. This amends one part of
[ADR-0018](0018-gateway-observation.md) (the required protected Ethernet
selector) and leaves the rest of it as decided.

## Context

ADR-0018 has the operator sign three distinct paths: WAN, protected
Ethernet and protected AP. The code enforces exactly three:

- `GATEWAY_ROLES = ("wan", "protected_wired", "protected_ap")` in
  `src/azazel_nexus/commissioning.py` and
  `runtime/src/azazel_nexus_runtime/observation_ticket.py`;
- `GatewayDraft` and `GatewayTopology` (`fabric_boundary.py`) require a
  wired identity for `protected_wired` and a wireless one for
  `protected_ap`;
- `read_gateway_topology` (`gateway_topology.py`) requires `br0`'s members
  to be exactly the wired and the AP port, and the WAN and the wired port to
  have carrier;
- the gateway observation ticket, the watcher
  (`observation_watch.py`) and the gateway HIL record
  (`hil_records/gateway.py`) each expect the three roles.

The owner wants the pilot to run with no Ethernet cable at all: the WAN on
a USB Wi-Fi adapter joined to an upstream network as a station, the
protected side on the built-in Wi-Fi as an access point. On 2026-12-11 the
pilot's re-commissioning stopped at `hil-preflight --gateway` with
`GATEWAY_TOPOLOGY_UNAVAILABLE` because the protected Ethernet port had no
link. With the cables removed, no gateway commission can pass, so no
observation is granted and ADR-0025's acceptance cannot run either.

A field kit that only has radios is an ordinary case for this product. A
wired protected port the operator does not use adds nothing to observation;
requiring a link on it makes the node depend on a cable to a device that
carries no traffic.

The WAN on Wi-Fi is already allowed: `read_gateway_topology` accepts a
wireless WAN in station mode. Only the protected Ethernet path is mandatory.

## Decision

**The protected Ethernet path becomes optional, and its absence is
signed.** The operator chooses, during commissioning, either one protected
Ethernet port or none. "None" is an explicit, signed field in the gateway
proposal, not an inference from a missing cable or an unread interface.
A proposal that is silent about it is refused, as today.

**`br0`'s members equal the signed protected set, exactly.** With no
protected Ethernet signed, `br0` must contain the AP port and nothing else.
A wired port that appears in `br0` without being signed is a changed bridge
and withdraws the scope, as ADR-0018 already provides for a changed bridge.
Adding a protected Ethernet port later needs a new commission.

**WAN and AP must be different radios.** When both are wireless, they must
be different physical devices (distinct composite identities, as all
gateway paths already are). One radio serving both roles, for example a
virtual station and AP on the same `phy`, is refused. The WAN radio is in
station mode; the AP radio is in AP mode; both are checked at commissioning
and by the watcher, as today.

**Everything else in ADR-0018 stands.** The capture scope stays `br0`
transit, management stays on the protected LAN (now the AP side only),
recovery stays the local console, the Edge gateway source still binds only
`br0`, and losing a required device (now the WAN or the AP) withdraws the
scope for the rest of the boot. A Wi-Fi WAN that loses its association is a
lost device under that rule.

**Records signed before this change keep their meaning.** A three-path
gateway proposal, its digest, its generation and its approval verify and
mean the same as before. A node commissioned with protected Ethernet runs
exactly as today.

**Nexus never holds the upstream Wi-Fi credentials.** Joining the WAN to an
upstream network is host provisioning (ADR-0018: "Network provisioning
belongs to the explicit Debian gateway setup"). No Nexus record, ledger or
status carries an SSID passphrase.

## Authority boundary

Unchanged. Nexus observes the bridge it was told to observe. It does not
bring links up, join networks, or alter the bridge. The commissioning
choice is the operator's, signed with the rest of the topology.

## Alternatives considered

- **Leave the rule and have the operator plug any device into the wired
  port.** It keeps the code, but the signed topology then claims a protected
  path that carries nothing, and a pulled cable withdraws observation of
  the radio side that is the real protected network.
- **Use the USB Ethernet adapter as the "wired" port with a loopback plug.**
  A workaround that signs a fiction; rejected for the same reason.
- **Make every role optional (an AP-less wired gateway too).** Not asked
  for. It can be a later ADR with the same pattern if needed.

## Risks

- A Wi-Fi WAN drops more often than a cable. Under ADR-0018 each drop
  withdraws observation until the next boot. That is conservative but may
  leave the node unobserved for long periods in a weak signal area.
  Question 2 below asks whether to keep that rule unchanged for a wireless
  WAN.
- The WAN station is exposed to the upstream radio network. Management on
  the WAN is still rejected, and the WAN is still outside `br0`. The
  upstream network's own security (WPA2/WPA3) is the provisioning's
  concern and is not something Nexus can verify.
- With only the AP on `br0`, every protected client is a radio client.
  Traffic that clients exchange inside the AP without crossing `br0` is not
  observed; the [gateway runbook](../hil-runbooks/gateway-transit.md)
  already excludes it from the detection guarantee.
- The proposal format changes shape. Every reader of the gateway record
  (draft, proposal export, generation binding, ticket, watcher, HIL record,
  status) must accept both shapes and refuse anything else; a reader that
  quietly treats a missing wired path as "none" would turn an unread field
  into a signed absence.

## Questions for the owner

1. Is "no protected Ethernet" a choice the operator makes and signs at
   commissioning (proposed), rather than something inferred from the
   hardware present?
2. A wireless WAN that loses its association: keep ADR-0018's rule (the
   scope is withdrawn for the rest of the boot; proposed), or allow it to
   reopen when the association returns?
3. Status and the UI: show the signed absence as a line ("protected
   Ethernet: none, signed") (proposed), or show nothing for it?
4. Does a gateway commissioned this way count for the first-light gateway
   acceptance ([#511](https://github.com/01rabbit/Azazel-Nexus/issues/511)),
   with the protected Ethernet rows of the gateway runbook recorded as "not
   applicable: none signed" (proposed)?

## Deferred to the implementation PR

1. The exact field and version of the gateway proposal, draft, ticket and
   HIL record shapes, and how the older shape is still read.
2. The wizard's prompt for the choice and its wording.
3. The changes to the gateway runbook and the operations document.

## Acceptance

On the pilot machine:

1. Commission with the WAN on one Wi-Fi radio (station), the AP on another,
   and no Ethernet cable, signing "no protected Ethernet". The preflight is
   ready, the gateway observation is granted, and traffic from an AP client
   is captured on `br0` and appears in status and the audit as one event.
2. Adding a wired port to `br0` withdraws the scope, and the record says
   why.
3. Disassociating the WAN withdraws the scope as a lost device (or as the
   answer to question 2 decides); the local console recovers.
4. A commission that names the same radio for WAN and AP is refused.
5. In CI: a three-path proposal signed before this change verifies with the
   same digest and grants as before; a proposal with the wired field missing
   (not "none") is refused.
6. ADR-0025's acceptance runs on this layout.

Record the signed topology (without hardware identifiers), the grant, the
acquisition and the withdrawal lines for each case.
