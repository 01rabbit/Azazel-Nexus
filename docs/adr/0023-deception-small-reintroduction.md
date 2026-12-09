# ADR-0023 · A small Deception: one tripwire port on the protected bridge

Status: **Proposed (2026-12-09).** Design only. Nothing here is implemented,
and nothing has run on the pilot machine. Until the owner accepts this ADR,
[AGENTS.md](../../AGENTS.md) "Removed: do not rebuild" and
[ADR-0012](0012-remove-deception.md) stay in force on every branch. This is a
parallel design proposal under
[#190](https://github.com/01rabbit/Azazel-Nexus/issues/190).

## Context

On 2026-12-09 the owner decided to bring Deception back "in a downsized form"
(小型化して導入) as personal research and asked for a concept demo soon.
[ADR-0015](0015-after-first-light-linked-loop.md) requires a design ADR before
any Deception code; this is that ADR for the smallest useful piece. Nothing
the removed design needed (a namespace, `CAP_SYS_ADMIN`, root units, AppArmor,
`azdecoy`, the exposure tier, approval v3) comes back, and no file is restored
from the archive.

The [Temporal Advantage handoff](../temporal-advantage-handoff.md) says "No
new runtime until individual ADR approval and applicable prerequisites". The
prerequisites that apply here are the ordering after first light
([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)), with First
Defense ([#513](https://github.com/01rabbit/Azazel-Nexus/issues/513)) next,
unless the owner makes an explicit exception. So no code, unit or prototype
branch exists before acceptance, and nothing runs on the pilot until all of
these hold:

1. the owner has accepted this ADR;
2. open questions 4 (the conflict below) and 5 are answered;
3. first light (#478) and First Defense (#513) have completed, or the owner
   has decided explicitly to run before them, given the Azazel #83
   preparation gate that precedes formal hardware testing;
4. the owner says to run it.

A demo on 2026-12-11 is a target, not a promise; it depends on item 3.

**Conflict.** ADR-0015 says Deception, when it comes back, "is directed by
Edge decisions and changes no authority". The handoff's summary says
"Deception is bounded by Edge approval", and its acceptance line for
Deception Lite asks for an "isolated minimal decoy and observation, authorized
by Edge". The tripwire departs from that in two ways: the operator enables it
and Edge neither directs nor authorises it, and it runs in the host's network
namespace rather than an isolated one. "No escape or protected reachability" is
not in conflict: the tripwire reads and forwards nothing, so a contact gains
no foothold or path. The argument for departing is that "changes no
authority" is the invariant that matters, and the tripwire decides, enforces
and moves nothing. This ADR does not settle the conflict on its own.

## Decision (proposed)

Nexus gets a **tripwire**: one TCP port on the gateway's own address on the
protected bridge, where no service is offered. It accepts a connection,
records who connected to which port, and closes it. It reads no bytes and
sends none. It does not redirect, block, throttle or answer.

- **One port, protected bridge only,** never on the WAN side.
- **No privilege.** A socket unit binds; the accepting service runs as a new
  unprivileged account `aztripwire` with no capability, no internet address
  family and no writable path. No namespace, `nft`, `ip` or AppArmor.
- **Evidence, in its own record class.** Each contact becomes a tripwire
  contact record sent to the existing intake, which selects that route by
  the kernel-attested peer identity of `aztripwire`, not by a static key.
  The intake writes it to a tripwire ledger kept apart from Edge's incident
  ledger, and auditd records it under a new non-Edge event name, never
  `edge.incident.*`. Status and the UI show contacts with a fixed
  explanation. This ADR opens no incident of Nexus origin: whether contacts
  are ever grouped into incidents or reach the explainer is deferred item 6.
- **Disabled by default and outside first light.** No loop unit depends on
  the tripwire, and first light runs with it off.
- **No redirect.** An Edge `redirect` is still shown as "Edge would …"; I4,
  HG-06, the exposure tier and approval v3 stay retired, and the
  `retired_deception` residue check stays in force.

## Authority boundary

Edge's deterministic arbiter stays the only decision and enforcement
authority. The tripwire decides and enforces nothing and can start or stop no
unit. Its records never pass through Edge's parser, never use Edge's event
names, never join or impersonate Edge records, and carry no Edge severity or
decision. They never count toward Edge's liveness, its incident ledger or
the intake's `open_incidents`, so contacts cannot
make a stopped Edge look alive, debit no Edge budget and are never advice
input. The copy says "contact", never "contained", "blocked" or "attack",
and states that Edge's decision is not part of the record.

## Risks

- **A new listening surface** on the protected LAN. It stays harmless
  because the service reads nothing and holds no internet family,
  capability or writable path; resource limits and caps only bound use.
- **The recorded source is an assertion, not an identity.** The peer
  address is what the network reports; a LAN host can spoof another's. A
  record names an address and does not attribute the contact to a host, and
  the copy says so. Per-source caps, if any, fall under deferred item 3.
- **Evidence can be exhausted on purpose** through the tripwire's own caps.
  Status must say so, and the caps never consume Edge's share of intake or
  auditd.
- **Benign contacts and fingerprinting.** Inventory apps and an admin's scan
  trip it too, hence "contact"; accept-and-close is easy to fingerprint.
- **Operator configuration.** The listen address is set in an operator
  drop-in, which may set nothing else; the product refuses any other
  directive, `ExecStartPre` included (deferred item 4).
- **Scope pressure on first light,** bounded by the start conditions above.

## Open questions for the owner

1. Banner: send one constant line before closing? It would be the first byte
   the product sends to an untrusted host.
2. Which port.
3. Does confinement to the protected bridge need a new HG identifier?
4. Is an operator-enabled tripwire, not directed or authorised by Edge and
   not in its own namespace, acceptable under ADR-0015 and the handoff? If
   yes, both are amended as below; if no, this ADR is rejected or waits for
   an Edge-directed design.
5. May a demo use an unsigned, operator-written address, or must it wait for
   a signed address and prefix under its own ADR? `br0` is a fixed product
   constant; no signed artifact carries the bridge address or prefix.

## Deferred to the implementation PR (not decided here)

1. Socket and boot ordering, keeping every loop unit free of the tripwire.
2. Intake routing, framing and backpressure, and sharing reader capacity.
3. Contact caps, tripwire ledger bounds and the auditd budget.
4. Address source and validation: address and prefix, the socket and peer
   checks, the bridge confinement mechanism and the drop-in check.
5. Status words and the additive tripwire section of the status read model.
6. Whether contacts are grouped into a separate tripwire incident class or
   reach the explainer. Either would need its own owner decision, since
   Nexus opens no incident of its own today.

## What would change on acceptance

- **AGENTS.md, "Removed".** The first bullet gains: "except the tripwire of
  ADR-0023: the units `azazel-tripwire.socket` and `azazel-tripwire.service`
  and the unprivileged account `aztripwire`; anything beyond that needs its
  own ADR." After "Edge itself may still report a redirect decision …": "A
  tripwire contact is an observation; Nexus shows it and acts on nothing."
- **AGENTS.md, unchanged.** "No unit is allowed an internet address family"
  and "no privileged `ExecStartPre`" stand: systemd binds the socket, as for
  `azazel-ui.socket`, and the service keeps `RestrictAddressFamilies=AF_UNIX`.
- **Listening surface.** Under "Nothing listens on a network" in
  [runtime-boundary](../runtime-boundary.md), the tripwire becomes the first
  listener off loopback (the UI socket is on loopback). The socket keeps
  `IPAddressDeny=any` and allows only the protected prefix, as
  `azazel-ui.socket` allows `localhost`; the prefix source is deferred item 4.
- **Owner decision L6** ([owner-decisions](../owner-decisions.md)) gets a
  dated amendment admitting the tripwire as a second adopted listener.
- **ADR-0012** status: "Partly superseded by ADR-0023 (accepted
  YYYY-MM-DD): a tripwire is reintroduced. The removal of the decoy design,
  I4, HG-06, the exposure tier and approval v3 stands, and so does the
  residue check."
- **auditd** accepts one new non-Edge event name for a tripwire contact, from
  the intake's uid only; its `edge.incident.*` set is unchanged.
- **ADR-0015 and the handoff** (open question 4), dated amendments to
  ADR-0015, to the handoff's summary sentence "Deception is bounded by Edge
  approval" and to its Deception Lite acceptance row:
  "Deception, when it comes back, changes no authority; a part that moves
  traffic is directed and authorised by Edge. An operator-enabled observer
  that moves nothing, such as the tripwire of ADR-0023, is allowed."
