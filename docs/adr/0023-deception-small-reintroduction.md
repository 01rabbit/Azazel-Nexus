# ADR-0023 · A small Deception: one tripwire port on the protected bridge

Status: **Proposed (2026-12-09).** Design only. Nothing here is implemented,
and nothing has run on the pilot machine. Until the owner accepts this ADR,
[AGENTS.md](../../AGENTS.md) "Removed: do not rebuild" and
[ADR-0012](0012-remove-deception.md) stay in force on every branch. This is a
parallel design proposal under
[#190](https://github.com/01rabbit/Azazel-Nexus/issues/190).

## Context

On 2026-12-09 the owner decided to bring Deception back "in a downsized form"
(小型化して導入) as personal research and asked for a concept demo soon. A
demo on 2026-12-11 is a target, not a promise: it waits for acceptance and
for the answers to open questions 5 and 6.
[ADR-0015](0015-after-first-light-linked-loop.md) requires a design ADR
before any Deception code; this is that ADR for the smallest useful piece.
The removed design (ADR-0012) needed a namespace, `CAP_SYS_ADMIN`, root
units, AppArmor profiles, `azdecoy`, an exposure tier and approval v3.
`ServiceProfile` keeps refusing all of them, and no file is restored from
the archive.

**Conflicts.** ADR-0015 says "Deception, when it comes back, is directed by
Edge decisions and changes no authority"; the
[Temporal Advantage handoff](../temporal-advantage-handoff.md) says
"Deception is bounded by Edge approval" and "no escape or protected
reachability". The tripwire is enabled by the operator, not directed by
Edge, and is reachable from the protected LAN by design. The argument for
departing is that "changes no authority" is the invariant that matters, and
the tripwire decides, enforces and moves nothing. This ADR does not settle
the conflict on its own (open question 5). Because the handoff says "No new
runtime until individual ADR approval", no code, unit or prototype branch
exists before acceptance.

## Decision (proposed)

Nexus gets a **tripwire**: one TCP port on the gateway's own
protected-bridge address (on the pilot, `br0`) where no service is offered.
It accepts a connection, records who connected to which port, and closes it.
It reads no bytes and sends none. It does not redirect, block, throttle or
answer. That is enough to carry a Deception event through intake, the
incident ledger, the explainer, status, the UI and auditd.

**In scope:** `azazel-tripwire.socket` and `azazel-tripwire.service` under a
new account `aztripwire`; a contact record sent to the existing intake as a
third peer route beside `passive` and `gateway`; an incident of origin
`nexus_tripwire` with a fixed explanation, and a tripwire section in status
and the UI built from counters and unit states.

**Out of scope:** any interaction or banner (open question 1); namespaces,
bridges, `nft` or `ip` calls; any redirect (an Edge `redirect` is still
shown as "Edge would …"); the external AZ-06 host; exposure tiers, approval
v3, `deception_scope` and their residue checks, which stay as they are; I4
and HG-06, whose identifiers stay retired; first light, which runs with the
tripwire disabled; more than one port; lifecycle records other than
`listening` and `refused`.

## Authority boundary

Edge's deterministic arbiter stays the only decision and enforcement
authority. The tripwire holds no capability, calls no firewall or routing
tool and can start or stop no unit. Its transitions use `nexus.tripwire.*`,
never `edge.incident.*`, and carry no severity, `edge_would` or `sid`. The
UI shows "Edge decision: none reported" unless Edge reported one for the
same source. The copy never says "contained", "blocked" or "attack".
Tripwire records never pass through `parse_edge_line`, so
`EDGE_NOT_OBSERVE_ONLY` is unchanged. A tripwire incident is never sent to
`mio.advise`, whose assessment is written around an Edge decision.

## Units

| Unit | Settings that matter |
| --- | --- |
| `azazel-tripwire.socket` (vendor) | no `ListenStream=`; `BindToDevice=br0`, `FreeBind=no`, `Accept=no`, `Backlog=16`; `DefaultDependencies=no`, `Requires=`/`After=sysinit.target`, `Before=`/`Conflicts=shutdown.target`, `Wants=`/`After=network-online.target`; `WantedBy=multi-user.target`; preset `disable`, not masked |
| `listen.conf` drop-in (operator) | one `ListenStream=<address>:<port>` |
| `azazel-tripwire.service` | `aztripwire`, only the intake socket's group, `AF_UNIX` only, `PrivateNetwork=yes`, no capability, no writable path, `MemoryMax=64M`, `TasksMax=8`, `LimitNOFILE=64`; `BindsTo=` the socket, `After=` the socket and `azazel-edge-intaked.service` (ordering only); `Restart=no`, systemd's default start limit; `WantedBy=multi-user.target`; preset `disable`, not masked, no grant marker |

As with the UI (U5), systemd binds and the service accepts on the inherited
fd; unlike U5, the operator enables both units, so the service starts at
boot (and with `enable --now`) rather than on the first connection. No unit gains an internet
family, a capability, root, an AppArmor profile or a privileged
`ExecStartPre`. The claim that nothing in the product listens on a network
stops being true: the socket unit does, on the protected bridge.

**Boot ordering.** A socket with default dependencies is ordered
`Before=sockets.target` whatever its `[Install]` says, so ordering it after
`network-online.target` would make `basic.target` and every loop unit wait
for the network, or form a cycle. `DefaultDependencies=no` with the explicit
replacements above avoids that; no loop unit gains an ordering on the
tripwire. On the pilot, `network-online.target` must mean that `br0` has its
static address; the implementation PR names the wait-online unit and shows
`systemd-analyze verify` without a cycle. `FreeBind=yes` is rejected: the
socket would listen on an address the host does not have. A missing address
fails the socket, status shows it, and nothing retries.

**Off.** Without the drop-in the vendor socket cannot load ("no Listen
setting"), which is the intended fail-closed state on every host that has
not opted in, first-light hosts included. `az-units-observe` reads units
only with `GetUnit` and `Properties.Get`, and `GetUnit` loads nothing, so a disabled,
unreferenced socket normally reads as the reader's own `not-loaded` whether
or not the drop-in exists. Status therefore does not tell "not configured"
from "disabled": for these two units only, `not-loaded`, `not-found` or
`bad-setting`, or loaded and `inactive`, is **off**, never an error or
alert, pinned by a test. Their `not-loaded` read is accepted without the
masked file state that governed units must have; they are not governed, and
the reader adds no call.

## Where the address comes from

Units are rendered before install and commissioning, so a host value cannot
be in them. The operator writes two files by hand, with the operator's own
privileges; no product unit gains a write path into `/etc/systemd` or
`/etc/azazel`. One is the drop-in. The tripwire is not governed, and
`activation_unit_files` refuses drop-ins only in service directories, which
a test pins. The other is `/etc/azazel/tripwire-listener.json` (`root:root`,
0644) with exactly `address`, `port` and `prefix`.

**Absolute rules**, applied by both the service and intake before anything
is compared against the file: `prefix` lies inside an RFC 1918 range and is
no wider than /16; `address` is a canonical IPv4 literal inside `prefix`,
not its network or broadcast address (so never unspecified, loopback,
multicast or link-local); `port` is in 1–65535. A file that is missing or
breaks a rule counts as absent: the service exits without sending anything,
and intake refuses every tripwire record. The product does not try to
recognise "the WAN"; the device binding keeps the port off it.

The files are not signed. [ADR-0018](0018-gateway-observation.md) signs
selectors, the bridge name and the operating scope, but no address. A signed
source would be an address and prefix in a new gateway proposal version
under its own ADR ([commissioning §4](../commissioning.md)), from which the
values file is generated (open question 6).

## Runtime check and lifecycle

At start the service reads the values file, requires `LISTEN_PID` to be its
own pid and `LISTEN_FDS` to be 1, and checks fd 3: `getsockname` returns a
two-element IPv4 tuple equal to the file's address and port, and
`SO_BINDTODEVICE` reads `br0`. It adopts the fd through a named constant,
`socket.socket(fileno=LISTEN_FD)`, and names no address family (the UI's
form; the boundary test refuses a literal `fileno=3`). Because the absolute rules never allow a
wildcard or loopback address in the file, a socket bound to one fails the
equality.

Lifecycle records are best effort, once per start, with no retry:
`listening` after the check and before the first `accept`; `refused` with a
reason code (`address_mismatch`, `port_mismatch`, `wrong_device`,
`fd_count_mismatch`) before exiting. Neither says whether the port is open;
status takes that from the socket unit's state in the tripwire units
snapshot (see Downstream path).

**After a refusal** (and on a missing or invalid values file) the service
exits non-zero, so it is `failed`. The socket is still bound, and with `Accept=no` the
pending connection retriggers the service at once, so systemd's default
start limit (5 in 10 s) soon fails the socket and closes the port. Until
then the kernel may complete handshakes on whatever address the drop-in
named. The check detects this fail-open window but cannot prevent it, and
Nexus may not stop a unit. Status therefore shows a tripwire socket that is
active while its service is `failed` as **socket still bound, service
failed**, a distinct operator alert that needs no record to arrive; a
service that is still starting or running raises nothing, so a normal boot
does not alert. The alert comes from unit states alone and can lag by one
`az-units-observe` period (30 s); status does not show the `refused`
record's reason, which is read from the ledger. The operator stops the
socket and fixes the drop-in.

Each start carries `boot_id` and `start_id` (`$INVOCATION_ID`);
`(boot_id, start_id, seq)` identifies a record. The service keeps nothing on
disk.

## Records and intake

Contact record, one JSON line per connection to intake, at most 1 KiB:

```json
{"schema": "azazel-nexus/tripwire-contact/v1", "boot_id": "...",
 "start_id": "...", "seq": 42, "observed_at": 1765420800.125,
 "listener": {"address": "<values address>", "port": 2323, "transport": "tcp"},
 "peer": {"address": "<peer>", "port": 51544},
 "bytes_read": 0, "dropped_since_last": 0}
```

State record: `schema` (`azazel-nexus/tripwire-state/v1`), `boot_id`,
`start_id`, `seq`, `observed_at`, `state` (`listening` with `reason` null,
or `refused` with a reason above), and `port`, always the file's port.

**Rate and losses.** The service sends one record at a time, at most 5 per
second (a token bucket, burst 20, over the whole service). That is its only
rate control. `dropped_since_last` counts only losses the sender can see: an
empty bucket, or a failed connect or send. It survives only in a stored
contact record; status does not sum it. Intake replies nothing, so a
record it closes after accepting (a second concurrent tripwire connection,
overload, a validation refusal) is counted by intake in the `tripwire`
field described below, which status shows.

**Intake.** The route is chosen by `SO_PEERCRED` uid (`aztripwire`), a
kernel-attested identity with no static key. Framing is unchanged: one line
per connection, `\n` then EOF, under `READ_DEADLINE_S`. Intake re-reads the
values file on each tripwire connection, so writing or editing it needs no
intake restart. The tripwire route gets at most one concurrent reader slot;
a second connection is closed and counted. It thus takes at most one slot
and about 5 connections a second from intake's shared capacity.

**Validation.** Key sets exactly as the schema, nested objects likewise;
canonical IPv4 literals; on a contact, `listener` equals the file's address
and port with `transport` `"tcp"`, and `peer.address` lies in `prefix`; on a
state record, `port` equals the file's; integers within fixed bounds;
`bytes_read` exactly 0; `observed_at` finite; `boot_id` and `start_id` in
their formats. A refused record is counted, never stored or shown.

**Intake status.** `edge-intake-status/v1` gains one optional field,
`tripwire` (`accepted`, `refused`, `busy`, `capped`, `open`; counters of the
current intake run, reset when intake restarts; `open` is the tracker's
open incident count), which its readers and
`status_view` accept as an optional key. The `refused` keys stay exactly
`REFUSAL_CODES`. Tripwire records never advance `accepted`, `processed`,
`last_accepted_at`, `last_processed_at` or `open_incidents`, so contacts
cannot make a stopped Edge look alive.

**Readiness.** Intake checks observation readiness for Edge routes in three
places, and the tripwire route skips all three: the accept-time
`_ready_state(route)` check (which would read `observation_reader` and close
the connection), the receive-time re-check after `parse_edge_line`, and the
worker's re-check of a queued `_QueuedObservation`. Tripwire lines take
their own receive branch and never reach `parse_edge_line`; their arrivals
carry no `ready_epoch` or `acquisition_epoch`; they are queued as their own
item type, written without the worker's re-check. The route is gated by the
peer uid alone.

## Downstream path

- **Evidence store:** only the contact that opens an incident is stored,
  as its own record type beside `EvidenceRecord` with a per-record digest
  (that store is not chained). Later contacts in the same incident are only
  counted.
- **Incident ledger:** a separate tracker keyed on (peer, port), with the
  existing `INCIDENT_IDLE_S` close, writes `nexus.tripwire.{opened,closed}`
  into the chain (`incident_id`, `src_ip`, `target_port`, `count`,
  `first_seen`, `last_seen`, `first_evidence`, `reason` on close; Edge
  fields absent, not null). There is no `updated` row; an incident's count
  is known only on its `closed` row. A state record becomes
  `nexus.tripwire.state` and opens no incident. When intake stops, the
  tracker closes its open incidents with reason `shutdown`, as Edge's
  tracker does; after an unclean stop, the `edge.incident.reset` row that
  intake writes on start closes any tripwire incident still open in the
  explainer and auditd.
- **Fixed caps, its own and not Edge's:** at most 16 tripwire incidents open
  at once and 256 opened per UTC day, held in memory for one intake run. A
  contact that would open one beyond either cap is counted in
  `tripwire.capped` and stores nothing. That bounds tripwire writes per
  intake run to about 256 evidence records and 512 ledger rows plus state
  rows a day (a restart starts the count again, and is itself a reset row),
  far below `SEGMENT_BYTES` and `INCIDENT_SEGMENT_BYTES`,
  so a host repeating connections cannot use up the day's segment that
  Edge's evidence and incidents share. Edge's opening budgets are never
  debited.
- **Explainer:** `read_transition` accepts the new shapes in the same PR as
  the writer. Incidents get the template below, never `mio.advise`, never
  `audit_severities`; state rows are verified and forwarded only.
- **auditd:** `nexus.tripwire.opened`/`.closed` (`incident_id`,
  `target_port`, `count`, `occurred_at`, `reason` on close; no peer address,
  no severity) and `nexus.tripwire.state` (`state`, `reason`, `port`,
  `occurred_at`), from the explainer's uid only, counted outside the severe
  frame.
- **Handoff, status, UI:** tripwire incidents never enter
  `recent-incidents/v1`, whose strict rows require Edge fields. The handoff
  labels its own section `"authority": "nexus_observation"` with no severity
  summary. Status gains an additive tripwire section of `status-view/4`
  with only what two existing producers write: on/off, socket and service
  state and the alert from the tripwire units snapshot below; the
  `tripwire` intake counters (including `open`); and, when `capped` is
  non-zero, a separate line "evidence not stored: tripwire caps reached".
  There is no per-incident row, last contact or drop count in status or
  the UI; the incident, its count and its explanation are read from the
  ledger and auditd. The UI shows that section alone; `operator-view/3` is
  untouched; goldens and vectors are regenerated with a `history` entry.
- **Units snapshot:** `OBSERVED_UNITS` and `units-status/v1` are unchanged.
  `az-units-observe` also writes a separate `tripwire-units/v1` snapshot of
  the two tripwire units into the same leaf, read only for the tripwire
  section; `systemd_bus._STATE_READ_UNITS` and its path allow-list gain the
  two units, and the exclusion set of
  `test_the_observed_units_are_exactly_the_packaged_services` gains
  `azazel-tripwire.service`. Unit states in status lag by up to one timer
  period and go stale after `UNITS_STALE_S`.

> A host on the protected LAN (<peer>) connected to port <port> on the
> gateway, where no service is offered. Nexus recorded the contact and
> closed the connection. Nexus did not redirect it or send it any data.

The stored explanation speaks only of Nexus's own action and says nothing
about blocking or about Edge. The "Edge decision" line
of the Authority section is added by status and the UI at read time from
Edge's own records, so a later Edge report is never contradicted by a
chained record.

## The demo

After acceptance and the answer to open question 6, installed by the
product's own procedure, run on the 8 GiB pilot only when the owner says so,
on the observe-only loop as first light leaves it.

0. The nft ruleset belongs to the enforcement side. If `br0` input does not
   accept the port, its owner changes it through its own procedure with the
   owner's authorisation, or the demo stops. Nexus never touches it.
1. Save `nft list ruleset`, `ip route` and the `br0` accept and WAN drop
   counters. Status shows the tripwire **off**.
2. Write the values file and drop-in, `systemctl daemon-reload`: status
   still shows **off**. `systemctl enable --now azazel-tripwire.socket
   azazel-tripwire.service`: status shows it listening, and the ledger has a
   `listening` row.
3. A phone on the AP connects to the port. The connection fails.
4. Status and the UI show `tripwire.accepted` at 1 and `open` at 1.
   Repeats raise `accepted`; `open` stays 1. After `INCIDENT_IDLE_S` (15
   minutes) without contact, `open` returns to 0 and the ledger's
   `nexus.tripwire.closed` row carries the count; the explainer's record
   carries the fixed explanation.
5. An Edge event for the same source, if any, is shown in Edge's words.
6. Verify auditd's chain (`state`, `opened`, `closed`) and the incident ledger's chain
   with the contact record that `first_evidence` names; the ruleset and
   routes match step 1.
7. Negative checks with counters before and after: (a) WAN host to the WAN
   address: no accept, no record; (b) WAN host routed to the bridge address:
   if the WAN drop counter rose, the result says nothing about
   `BindToDevice=` alone (a temporary WAN accept to test it is the owner's
   call, made by the enforcement side as in step 0); (c) optionally, a
   source outside `prefix` on `br0`: intake refuses and counts the record.
8. Reboot while enabled: socket active, service running, a `listening` row
   with the new `boot_id`.
9. `systemctl disable --now` both units: status shows **off**.

The demo shows the loop and the boundary, not that the tripwire catches real
intruders.

## Risks

- **A new listening surface** on the protected LAN, reachable by any host
  there. Accept-and-close with no read limits it to the kernel's TCP stack
  and one accept loop. What makes attacks impossible rather than tedious is
  that the service reads nothing and has no internet family, capability or
  writable path. Backlog, file and task limits, the send bucket, intake's
  single slot and the tripwire's own incident caps only bound resource use;
  none of them draws on Edge's share.
- **The caps can be used up on purpose.** One LAN host holding several
  addresses in `prefix`, or a few hosts together, can keep 16 incidents open
  or spend the 256 a day; after that, contacts are only counted and no
  evidence is stored until a slot frees, the day rolls over or intake
  restarts. Status shows a non-zero `capped` as its own line so the
  operator sees that evidence is no longer being stored.
- **Benign contacts** (inventory apps, service discovery, an admin's scan),
  hence "contact", not "attack". Accept-and-close is also easy to
  fingerprint, which a concept demo can accept.
- **Reading as authority.** Rows next to Edge decisions invite the reader to
  think Nexus judged the host; review the actual strings.
- **Unsigned, partly unverified configuration.** The product checks the
  drop-in only through what the fd check sees (address, port, device, fd
  count); any other line in it is unchecked.
- **Scope pressure on first light.** Preset `disable`, no loop unit gains a
  dependency or ordering on the tripwire, an unconfigured host shows only
  "off", and nothing merges to `main` before acceptance and the
  owner's word on ordering against #478.

## Open questions for the owner

1. Banner: send one constant line before closing? It would be the first
   byte the product sends to an untrusted host, and it imitates a product.
2. Which port. The sketch uses 2323. More than one needs an amendment.
3. Governed or not. This follows U5: operator-enabled, no grant marker.
4. Does confinement to `br0` need a new HG identifier?
5. Is an undirected tripwire acceptable under ADR-0015 and the handoff? If
   yes, both are amended as below; if no, this ADR is rejected or waits for
   an Edge-directed design.
6. May the demo use the unsigned operator files, or must it wait for a
   signed address and prefix under its own ADR?

## What would change on acceptance

- **AGENTS.md.** The first "Removed" bullet gains "except the tripwire of
  ADR-0023: one unprivileged service, bound to its socket unit, that accepts
  on one port of the protected bridge address, records the contact and
  closes; anything beyond that needs its own ADR". After "Edge itself may
  still report a redirect decision …": "A tripwire contact is an
  observation; Nexus shows it and acts on nothing." The ServiceProfile
  bullet gains: "Only `azazel-ui.socket` (loopback) and
  `azazel-tripwire.socket` (the protected bridge address) listen; each hands
  its socket to an `AF_UNIX`-only service."
- **ADR-0012** status: "Partly superseded by ADR-0023 (accepted
  YYYY-MM-DD): a tripwire is reintroduced. The removal of the decoy design,
  I4, HG-06, the exposure tier and approval v3 stands, and so does the
  residue check."
- **ADR-0015 and the handoff** (open question 5), dated amendments:
  "Deception, when it comes back, changes no authority; a part that moves
  traffic is directed by (bounded by) Edge decisions. An undirected
  observer such as the tripwire of ADR-0023 is allowed and is reachable
  from the protected LAN by design."
- **Owner decision L6** ([owner-decisions](../owner-decisions.md)) made the
  adopted-listener class for the UI module alone; a second module widens it,
  so L6 gets a dated amendment and [operator-ui](../operator-ui.md)'s
  "listener exemption was not widened" text names both modules. In
  `tests/unit/test_runtime_boundary.py`, `ADOPTED_LISTENER` (already an
  exact-path pin) gains the tripwire accept module, which adopts fd 3,
  accepts and closes, and nothing else; `ADOPTED_FORBIDDEN` is unchanged,
  and `test_the_adoption_allowance_is_the_ui_module_alone` and
  `test_the_ui_only_adopts_its_inherited_loopback_socket` are renamed and
  hold each adopting module to one constructor, the fileno adoption. The
  sender to intake is a separate module that adopts nothing; the default
  scan covers it, and its `AF_UNIX` connect and send are allowed there as
  for any other runtime module.
- **[runtime-boundary](../runtime-boundary.md)** and the `ServiceProfile`
  and `SHARED_HARDENING` comments stop saying nothing listens on a network.

The file-by-file implementation list belongs in the implementation PR.
