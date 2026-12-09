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
demo on 2026-12-11 is a target, not a promise: it waits for every item of
the gate list under [The demo](#the-demo), and one of those items is an
owner decision that first light (#478) has not yet made possible.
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
protected-bridge address, on the bridge `br0`, where no service is offered.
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
tripwire disabled; more than one port; any lifecycle record (the unit
states carry the lifecycle); a count of sender-side losses; a per-source
join with Edge records.

## Authority boundary

Edge's deterministic arbiter stays the only decision and enforcement
authority. The tripwire holds no capability, calls no firewall or routing
tool and can start or stop no unit. Its transitions use `nexus.tripwire.*`,
never `edge.incident.*`, and carry no severity, `edge_would` or `sid`. The
tripwire section of status and the UI carries one fixed line, "Nexus
observation; Edge decision: not part of this record", and joins nothing
with Edge's records. The copy never says "contained", "blocked" or "attack".
Tripwire records never pass through `parse_edge_line`, so
`EDGE_NOT_OBSERVE_ONLY` is unchanged. A tripwire incident is never sent to
`mio.advise`, whose assessment is written around an Edge decision.

## Units

| Unit | Settings that matter |
| --- | --- |
| `azazel-tripwire.socket` (vendor) | no `ListenStream=`; `BindToDevice=br0`; `FreeBind=no`, `Accept=no`, `Backlog=16`; `DefaultDependencies=no`, `Requires=`/`After=sysinit.target`, `Before=`/`Conflicts=shutdown.target`, `Wants=`/`After=network-online.target`; `WantedBy=multi-user.target`; preset `disable`, not masked |
| `listen.conf` drop-in (operator) | one `ListenStream=<address>:<port>` |
| `azazel-tripwire.service` | `aztripwire`, only the intake socket's group, `AF_UNIX` only, `PrivateNetwork=yes`, no capability, no writable path, `MemoryMax=64M`, `TasksMax=8`, `LimitNOFILE=64`; `BindsTo=` the socket, `After=` the socket and `azazel-edge-intaked.service` (ordering only); `Restart=no`, systemd's default start limit; no `[Install]` section, not masked, no grant marker |

As with the UI (U5), systemd binds, the service accepts on the inherited fd,
and the operator enables the socket alone; the service starts on the first
connection. `br0` is the product constant that commissioning and the
gateway topology already fix (`GatewayDraft` refuses any other bridge), so
the vendor socket names it and no host value is needed for it. No
vendor unit gains an internet family, a capability, root, an AppArmor
profile or a privileged `ExecStartPre`; the operator's drop-in is outside
that statement (see Risks). The claim that nothing in the product listens on a network
stops being true: the socket unit does, on the protected bridge.

**Boot ordering.** A socket with default dependencies is ordered
`Before=sockets.target`, so ordering it after `network-online.target` would
make `basic.target` and every loop unit wait for the network, or form a
cycle. `DefaultDependencies=no` avoids that and also keeps
`multi-user.target` from gaining an implicit `After=` on the socket. The
service is not enabled; an enabled one would make `multi-user.target` wait
for the network through the socket. An enabled socket still pulls the
wait-online unit into every boot. On the pilot, `network-online.target` must mean that
the bridge has its static address; the implementation PR names the
wait-online unit and shows `systemd-analyze verify` without a cycle and
`systemd-analyze critical-chain multi-user.target` without the tripwire. `FreeBind=yes` is rejected: the
socket would listen on an address the host does not have. A missing address
fails the socket, status shows it, and nothing retries.

**Off.** Without the drop-in the vendor socket cannot load ("no Listen
setting"), the intended fail-closed state on every host that has not opted
in, first-light hosts included. The reader loads nothing, so a disabled
socket reads as `not-loaded` whether or not the drop-in exists, and status
does not tell "not configured" from "disabled". The tripwire units are not
governed, so that read needs no masked file state.

**Status words.** Each unit's entry in the snapshot has `status`
(`read` or `unknown`), `load_state`, `active_state` and `reason_code`. S is
the socket's entry and V the service's. Status shows exactly one word, by
the first row whose predicate holds:

| Predicate | Status shows | Alert |
| --- | --- | --- |
| snapshot missing or older than `UNITS_STALE_S` | unknown (stale) | no |
| S or V has `status` `unknown` | unknown (`reason_code`, the socket's first) | no |
| S `load_state` is not `loaded`, or S `active_state` is `inactive` | off | no |
| S `active_state` is `failed` | failed (port closed) | no |
| S `active_state` is `active` and V `active_state` is `failed` | socket still bound, service failed | yes |
| S `active_state` is `active` and V `active_state` is `active`, `activating` or `inactive` | on | no |
| otherwise | socket and service `active_state` as read | no |

The reader's `not-loaded` comes with `active_state` `inactive` and so is
off on either test. A test pins every row, including S `inactive` with V
`failed` (off: the operator stopped the socket after a refusal) and S
`failed` with V `failed` (the start limit closed the port).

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
recognise "the WAN"; the vendor `BindToDevice=br0` keeps the port off it
whatever address the drop-in names, and the service refuses a socket bound
to any other device.

The files are not signed. [ADR-0018](0018-gateway-observation.md) signs
selectors, the bridge name and the operating scope, but no address. A signed
source would add an address and prefix in a new gateway proposal version
under its own ADR ([commissioning §4](../commissioning.md)), from which the
values file is generated (open question 6).

## Runtime check and lifecycle

At start the service reads the values file, requires `LISTEN_PID` to be its
own pid and `LISTEN_FDS` to be 1, and checks fd 3: `getsockname` returns a
two-element IPv4 tuple equal to the file's address and port, and
`SO_BINDTODEVICE` reads the constant `br0`. It adopts the fd through a named constant,
`socket.socket(fileno=LISTEN_FD)`, and names no address family (the UI's
form; the boundary test refuses a literal `fileno=3`). Because the absolute rules never allow a
wildcard or loopback address in the file, a socket bound to one fails the
equality.

There is no lifecycle record. On a failed check (and on a missing or
invalid values file) the service writes one reason code
(`address_mismatch`, `port_mismatch`, `wrong_device`, `fd_count_mismatch`,
`values_absent`) to its journal and exits non-zero, so it is `failed`; it
sends nothing to intake. The unit states are the only signal, read through
the table under Status words.

Because the service starts on the first connection, the check runs then,
not at boot. Until a first contact, a drop-in naming another address or port
on `br0` shows **on**; the first contact makes the service refuse it, and
intake would refuse its records anyway, since `listener` must equal the file.

**The fail-open window.** After a refusal the socket is still bound, and
with `Accept=no` the pending connection retriggers the service at once, so
systemd's default start limit (5 in 10 s) soon fails the socket and closes
the port. Until then the kernel may complete handshakes on whatever `br0`
address the drop-in named. The check detects this window but cannot prevent it, and
Nexus may not stop a unit. The alert row (socket `active`, service
`failed`) needs no record to arrive, and a service that is still starting
or running raises nothing, so a normal start does not alert. The alert comes
from unit states alone and lags by up to one `az-units-observe` period
(30 s), so a window shorter than that may never raise it: status then goes
straight to **failed (port closed)**, and the window is visible only in the
journal. Either way the operator stops the socket and fixes the drop-in.

Each start's contacts carry `boot_id` and `start_id` (`$INVOCATION_ID`);
`(boot_id, start_id, seq)` identifies a contact record. The service keeps
nothing on disk.

## Records and intake

Contact record, one JSON line per connection to intake, at most 1 KiB:

```json
{"schema": "azazel-nexus/tripwire-contact/v1", "boot_id": "...",
 "start_id": "...", "seq": 42, "observed_at": 1765420800.125,
 "listener": {"address": "<values address>", "port": 2323, "transport": "tcp"},
 "peer": {"address": "<peer>", "port": 51544},
 "bytes_read": 0}
```

**Rate and losses.** The service sends one record at a time, at most 5 per
second (a token bucket of one token, no burst, over the whole service). That
is its only rate control. A contact the sender drops (an empty bucket, a
failed connect or send) is not counted anywhere; an incident's count is
therefore a lower bound. Intake replies nothing, so a record it closes
after accepting (overload or a validation refusal) is counted by intake in
`tripwire.refused`, which status shows.

**Intake.** The route is chosen by `SO_PEERCRED` uid (`aztripwire`), a
kernel-attested identity with no static key. Framing is unchanged: one line
per connection, `\n` then EOF, under `READ_DEADLINE_S`, through the same
inline read and reader slots as every peer; there is no tripwire slot of its
own. Intake re-reads the values file on each tripwire connection, so writing
or editing it needs no intake restart. The tripwire thus takes at most
about 5 connections a second from intake's shared capacity.

**Validation.** Key sets exactly as the schema, nested objects likewise;
canonical IPv4 literals; `listener` equals the file's address and port with
`transport` `"tcp"`, and `peer.address` lies in `prefix`; integers within fixed bounds;
`bytes_read` exactly 0; `observed_at` finite; `boot_id` and `start_id` in
their formats. A refused record is counted, never stored or shown.

**Intake status.** `edge-intake-status/v1` gains one optional field,
`tripwire` (`accepted`, `refused`, `capped`, `open`, each a single
non-negative integer; counters of contact records in the current intake run,
reset when intake restarts; `open` is the tracker's open incident count),
which its readers and `status_view` accept as an optional key. The top-level
`refused` keys stay exactly `REFUSAL_CODES`, and a tripwire connection closed
as overloaded is counted in `tripwire.refused`, not there. Tripwire records never advance `accepted`, `processed`,
`last_accepted_at`, `last_processed_at` or `open_incidents`, so contacts
cannot make a stopped Edge look alive.

**Readiness.** Tripwire records skip every Edge observation-readiness
check; the route is gated by the peer uid alone.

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
  is known only on its `closed` row. When intake stops, the tracker closes
  its open incidents with reason `shutdown`, as Edge's tracker does. After
  an unclean stop nothing closes them: the ledger and auditd keep an
  `opened` row with no `closed` row, and a reader pairs it with the next
  `edge.incident.reset` row in the incident ledger itself. The explainer's
  reset branch is unchanged and forwards nothing for tripwire incidents;
  `CLOSE_REASONS` is unchanged.
- **Fixed caps, its own and not Edge's:** at most 16 tripwire incidents open
  at once and 256 opened per UTC day, held in memory for one intake run. A
  contact that would open one beyond either cap is counted in
  `tripwire.capped` and stores nothing. That bounds tripwire writes per
  intake run to about 256 evidence records and 512 ledger rows a day (a
  restart starts the count again, and is itself a reset row),
  far below `SEGMENT_BYTES` and `INCIDENT_SEGMENT_BYTES`,
  so a host repeating connections cannot use up the day's segment that
  Edge's evidence and incidents share. Edge's opening budgets are never
  debited.
- **Explainer:** `read_transition` accepts the new shapes in the same PR as
  the writer. Tripwire transitions never enter `Selection`, its pending
  queue or its stale check, so they take no place an Edge opening needs; the
  explainer renders the fixed template below for each as it reads it. Never
  `mio.advise`, never `audit_severities`.
- **auditd:** `nexus.tripwire.opened`/`.closed` (`incident_id`,
  `target_port`, `count`, `occurred_at`, `reason` on close; no peer address,
  no severity), from the explainer's uid only. They fall outside
  `edge.incident.*`, so auditd classes them `service`: each event type gets
  its own `SERVICE_RATE` bucket under that uid (burst 256), and no incident
  daily cap or severe frame is touched. Across intake restarts more than 256
  openings a day can arrive; auditd then refuses with its existing rate
  summary.
- **Handoff, status, UI:** tripwire incidents never enter
  `recent-incidents/v1`, whose strict rows require Edge fields. The handoff
  labels its own section `"authority": "nexus_observation"` with no severity
  summary. Status gains an additive tripwire section of `status-view/4`
  with only what two existing producers write: the status word and alert
  of the Status words table, from the tripwire units snapshot below; the
  `tripwire` intake counters (including `open`); the fixed authority line
  of the Authority boundary; and, when `capped` is non-zero, a separate
  line "evidence not stored: tripwire caps reached".
  There is no per-incident row, last contact or drop count in status or
  the UI; the incident, its count and its explanation are read from the
  ledger and auditd. The UI shows that section alone; `operator-view/3` is
  untouched; goldens and vectors are regenerated with a `history` entry.
- **Units snapshot:** `OBSERVED_UNITS` and `units-status/v1` are unchanged.
  `az-units-observe` writes a separate `tripwire-units/v1` snapshot of the
  two tripwire units, read only for the tripwire section. Unit states in
  status lag by up to one timer period and go stale after `UNITS_STALE_S`.

> A host on the protected LAN (<peer>) connected to port <port> on the
> gateway, where no service is offered. Nexus recorded the contact and
> closed the connection. Nexus did not redirect it or send it any data.

The explanation speaks only of Nexus's own action, so a later Edge report
is never contradicted by a chained record.

## The demo

**Gate list** (the only one; Context refers here). The demo runs only when
all of these hold: (1) the owner has accepted this ADR; (2) open questions 5
and 6 are answered; (3) either first light (#478) has completed, or the
owner has decided explicitly to run the demo on the pilot before #478,
given the preparation gate (Azazel #83) that precedes formal hardware
testing; (4) the owner says to run it. The 2026-12-11 target depends on (3)
being an owner decision, because first light has not run. It is installed
by the product's own procedure on the 8 GiB pilot.

0. The nft ruleset belongs to the enforcement side. If `br0` input does not
   accept the port, its owner changes it through its own procedure with the
   owner's authorisation, or the demo stops. Nexus never touches it.
1. Save `nft list ruleset`, `ip route` and the `br0` accept and WAN drop
   counters. Status shows the tripwire **off**.
2. Write the values file and drop-in, `systemctl daemon-reload`: status
   still shows **off**. `systemctl enable --now azazel-tripwire.socket`:
   status shows **on** (socket `active`, service `inactive`).
3. A phone on the AP connects to the port. The connection opens and is
   closed by the gateway at once, with no data received.
4. Status and the UI show `tripwire.accepted` at 1 (it counts contact
   records only) and `open` at 1.
   Repeats raise `accepted`; `open` stays 1. After `INCIDENT_IDLE_S` (15
   minutes) without contact, `open` returns to 0 and the ledger's
   `nexus.tripwire.closed` row carries the count; the explainer's record
   carries the fixed explanation.
5. The tripwire section shows the fixed line "Nexus observation; Edge
   decision: not part of this record" and nothing joined from Edge.
6. Verify auditd's chain (`opened`, `closed`) and the incident ledger's
   chain with the contact record that `first_evidence` names; the ruleset
   and routes match step 1.
7. Negative checks with counters before and after: (a) WAN host to the WAN
   address: no accept, no record; (b) WAN host routed to the bridge address:
   if the WAN drop counter rose, the result says nothing about
   `BindToDevice=` alone (a temporary WAN accept to test it is the owner's
   call, made by the enforcement side as in step 0); (c) optionally, a
   source outside `prefix` on `br0`: intake refuses and counts the record.
8. Reboot while enabled: status shows **on** again. A contact after the
   reboot carries the new `boot_id`.
9. `systemctl disable --now azazel-tripwire.socket` and `systemctl stop
   azazel-tripwire.service`: status shows **off**.

The demo shows the loop and the boundary, not that the tripwire catches real
intruders.

## Risks

- **A new listening surface** on the protected LAN, reachable by any host
  there. Accept-and-close with no read limits it to the kernel's TCP stack
  and one accept loop. What makes attacks impossible rather than tedious is
  that the service reads nothing and has no internet family, capability or
  writable path. Backlog, file and task limits, the send bucket and the
  tripwire's own incident caps only bound resource use. The caps, the
  explainer path and auditd's buckets are the tripwire's own; intake's reader
  slots are shared, and a tripwire connection can hold one while an Edge
  burst arrives, bounded by the sender's 5 a second.
- **The caps can be used up on purpose.** One LAN host holding several
  addresses in `prefix`, or a few hosts together, can keep 16 incidents open
  or spend the 256 a day; after that, contacts are only counted and no
  evidence is stored until a slot frees, the day rolls over or intake
  restarts. Status shows a non-zero `capped` as its own line so the
  operator sees that evidence is no longer being stored.
- **Benign contacts** (inventory apps, service discovery, an admin's scan),
  hence "contact", not "attack". Accept-and-close is also easy to
  fingerprint, which a concept demo can accept.
- **Unsigned, partly unverified configuration.** The product checks the
  drop-in only through what the fd check sees (address, port, device, fd
  count), and only at the first contact; any other line in it is unchecked. A socket drop-in can add
  `ExecStartPre=`/`ExecStartPost=`/`ExecStopPost=` commands that run as
  root, or `Service=` to hand the port to another service, and the product
  does not see either. The operator is already root, so this is no
  escalation, but the "no root, no privileged pre-start" statement covers
  the vendor units only.
- **Scope pressure on first light.** Preset `disable`, no loop unit gains a
  dependency or ordering on the tripwire, an enabled socket adds the
  wait-online unit to boot but does not delay `multi-user.target`, an
  unconfigured host shows only "off", and nothing merges to `main` before acceptance and the
  owner's word on ordering against #478.

## Open questions for the owner

1. Banner: send one constant line before closing? It would be the first
   byte the product sends to an untrusted host, and it imitates a product.
2. Which port. The sketch uses 2323. More than one needs an amendment.
3. Governed or not. This follows U5: operator-enabled, no grant marker.
4. Does confinement to the protected bridge need a new HG identifier?
5. Is an undirected tripwire acceptable under ADR-0015 and the handoff? If
   yes, both are amended as below; if no, this ADR is rejected or waits for
   an Edge-directed design.
6. May the demo use the unsigned operator files, or must it wait for a
   signed address and prefix under its own ADR? (The bridge is already the
   signed constant `br0`.)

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
  so L6 gets a dated amendment and [operator-ui](../operator-ui.md) names
  both modules. The boundary tests admit a second adopting module, the
  tripwire's accept module; its sender to intake adopts nothing.
- **[runtime-boundary](../runtime-boundary.md)**, the `ServiceProfile` and
  `SHARED_HARDENING` comments and `hardening.py`'s socket comments stop
  saying nothing listens on a network, and the sentence that every unit file
  sets `IPAddressDeny=any` gains an exception: the tripwire socket carries
  no IP list on purpose (it must accept any LAN peer) and relies on
  `BindToDevice=br0` and intake's peer-prefix check. The socket renderer's
  check asserts that absence.

The file-by-file implementation list belongs in the implementation PR.
