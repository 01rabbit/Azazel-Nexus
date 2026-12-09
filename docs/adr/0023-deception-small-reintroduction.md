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
the removed design needed (namespace, `CAP_SYS_ADMIN`, root, AppArmor,
`azdecoy`, exposure tier, approval v3) or its archived files comes back.

The [Temporal Advantage handoff](../temporal-advantage-handoff.md) allows
no new runtime before ADR approval and prerequisites: first light
([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)), then First
Defense ([#513](https://github.com/01rabbit/Azazel-Nexus/issues/513)). So no
code, unit or prototype branch exists before acceptance, and nothing runs on
the pilot until all of these hold:

1. the owner has accepted this ADR;
2. open questions 4 (the conflict below) and 5 are answered;
3. first light (#478) and First Defense (#513) have completed, or the owner
   has decided explicitly to run before them, given the Azazel #83
   preparation gate that precedes formal hardware testing;
4. the owner says to run it.

A demo on 2026-12-11 is a target, not a promise; it depends on item 3.

**Conflict.** ADR-0015 says returning Deception "is directed by Edge
decisions and changes no authority", and the handoff asks for an "isolated
minimal decoy and observation, authorized by Edge". The tripwire is enabled
by the operator, not Edge, and runs in the host's network namespace. The
argument for departing is that "changes no authority" is the invariant that
matters, and the tripwire decides, enforces, forwards and moves nothing. This
ADR does not settle the conflict on its own (open question 4).

## Decision (proposed)

Nexus gets a **tripwire**: one TCP port on the gateway's own address on the
protected bridge, where no service is offered. It accepts a connection,
records who connected to which port, and closes it. It reads no bytes and
sends none. It does not redirect, block, throttle or answer. "Tripwire" here
is a working name, distinct from the activation pass's out-of-scope grant
check of the same name; the final name is open question 6.

- **One port, protected bridge only,** never on the WAN side.
- **No privilege.** A socket unit binds; the accepting service runs as a new
  unprivileged account with no capability, no internet address family and no
  writable path. No namespace, `nft`, `ip` or AppArmor.
- **Evidence, in its own record class.** Each contact becomes a tripwire
  contact record sent to the existing intake, which selects that route by
  the kernel-attested peer identity of the new account, not by a static key,
  and keeps it apart from Edge's incident records. Status and the UI show
  contacts with a fixed explanation. This ADR opens no incident of Nexus
  origin (deferred item 6).
- **Disabled by default and outside first light.** No loop unit depends on
  the tripwire, and first light runs with it off.
- **Started only through activation.** The tripwire units are governed like
  the loop's grantable services: they join the grantable set (the first
  socket unit to do so), and a pass grants them only when the signed lease
  names them. The operator turns the tripwire on through commissioning,
  never by starting a unit directly.
- **No redirect.** An Edge `redirect` is still shown as "Edge would …"; I4,
  HG-06, the exposure tier and approval v3 stay retired, and the
  `retired_deception` residue check stays in force.

## Authority boundary

Edge's deterministic arbiter stays the only decision and enforcement
authority. The tripwire decides and enforces nothing and can start or stop no
unit. Its records never pass through Edge's parser, never use Edge's event
names (auditd gains one non-Edge event name for them), never join or
impersonate Edge records, and carry no Edge severity or decision. They never
count toward Edge's liveness or incidents, debit no Edge budget and are never
advice input. The copy says "contact", never "contained", "blocked" or
"attack", and states that Edge's decision is not part of the record.

Nexus, its installer and its operator procedure never add, change or ask
for a rule in Edge's host firewall or bridge policy to admit the tripwire
port. If Edge's policy drops the traffic, the tripwire sees nothing; status
then shows no contacts and must not read as "no one tried".

## Risks

- **A new listening surface** on the protected LAN, kept harmless by reading
  nothing and holding no internet family, capability or writable path.
- **The recorded source is an assertion, not an identity.** A LAN host can
  spoof another's address; a record names an address, attributes nothing to
  a host, and the copy says so.
- **Evidence can be exhausted on purpose** through the tripwire's own caps;
  status must say so.
- **Benign contacts and fingerprinting.** Inventory apps and an admin's scan
  trip it too, hence "contact"; accept-and-close is easy to fingerprint.
- **Scope pressure on first light,** bounded by the start conditions.

## Open questions for the owner

1. Banner: send one constant line before closing? It would be the first byte
   the product sends to an untrusted host.
2. Which port.
3. Does confinement to the protected bridge need a new HG identifier?
4. Is the conflict above acceptable? If yes, ADR-0015 and the handoff are
   amended as below; if no, this ADR is rejected or waits for an
   Edge-directed design.
5. May a demo use an unsigned, operator-written address, or must it wait for
   a signed address and prefix under its own ADR? `br0` is a fixed product
   constant; no signed artifact carries the bridge address or prefix.
6. Name: keep "tripwire" or choose one that does not clash with the
   activation term (for example "contact port"), for the feature, its two
   units and its account.

## Deferred to the implementation PR (not decided here)

1. Socket and boot ordering, keeping every loop unit free of the tripwire.
2. Intake routing, framing and backpressure, and sharing reader capacity.
3. Contact caps, tripwire ledger bounds and the auditd budget.
4. Address source and validation: address and prefix, the socket and peer
   checks, the bridge confinement mechanism and the drop-in check.
5. Status words and the additive tripwire section of the status read model.
6. Whether contacts are grouped into incidents or reach the explainer; either
   needs its own owner decision, since Nexus opens no incident today.

## What would change on acceptance

- **AGENTS.md, "Removed".** The first bullet gains: "except the tripwire of
  ADR-0023 (one socket unit, one service unit and one unprivileged account,
  named per its open question 6); anything beyond that needs its own ADR."
  After "Edge itself may still report a redirect decision …": "A tripwire
  contact is an observation; Nexus shows it and acts on nothing." Its rules
  on internet address families and privileged `ExecStartPre` stand: systemd
  binds the socket, as for `azazel-ui.socket`.
- **Listening surface.** Under "Nothing listens on a network" in
  [runtime-boundary](../runtime-boundary.md), the tripwire becomes the first
  listener off loopback, allowing only the protected prefix (deferred item 4).
- **Owner decision L6** ([owner-decisions](../owner-decisions.md)) gets a
  dated amendment admitting the tripwire as a second adopted listener.
- **ADR-0012** status: "Partly superseded by ADR-0023 (accepted
  YYYY-MM-DD): a tripwire is reintroduced. The removal of the decoy design,
  I4, HG-06, the exposure tier and approval v3 stands, and so does the
  residue check."
- **Activation.** The two tripwire units become grantable by the lease.
- **ADR-0015 and the handoff** get dated amendments per open question 4:
  decoys stay isolated and authorised by Edge; the ADR-0023 tripwire is the
  one exception, and any other part needs its own ADR.
