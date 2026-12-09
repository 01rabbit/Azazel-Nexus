# ADR-0023 · A small Deception: one tripwire port on the protected bridge

Status: **Proposed (2026-12-09).** Design only. Nothing here is implemented,
and nothing has run on the pilot machine. Until the owner accepts this ADR,
[AGENTS.md](../../AGENTS.md) "Removed: do not rebuild" and
[ADR-0012](0012-remove-deception.md) stay in force on every branch, not only
on `main`. This ADR is a parallel design proposal under
[#190](https://github.com/01rabbit/Azazel-Nexus/issues/190), which tracks the
Deception Lite design proposals of the linked loop.

## Context

The owner decided on 2026-12-09 to bring Deception back "in a downsized form"
(小型化して導入), as personal research, and asked for a concept demo soon
(2026-12-11 was named). That date is not reachable under this ADR: the demo
waits for the owner's acceptance, for the ADR-0015 and handoff amendments
(open question 5) and for the owner's choice on where the listener address
comes from (open question 6). [ADR-0015](0015-after-first-light-linked-loop.md) already names
Deception as part of the loop after first light and requires a design ADR
before any code. This is that ADR for the smallest useful piece.

The removed design (on `archive/pre-first-light`, see ADR-0012) needed a
network namespace, `CAP_SYS_ADMIN`, root units, four AppArmor profiles, the
`azdecoy` account, an exposure tier and approval v3. The current
`ServiceProfile` refuses every one of those, and this proposal keeps it that
way. It does not restore any file from the archive; the old documents were
read for their refusal rules only (no wildcard address, no loopback, a cap on
listeners, never store what the attacker sends). This proposal tightens the
cap to one listener.

**Conflict with ADR-0015.** ADR-0015 lists under "What does not change":
"Deception, when it comes back, is directed by Edge decisions and changes no
authority", and its open question asks how Deception "is driven by Edge's
redirect decisions". The tripwire proposed here is not directed by Edge. The
operator enables it, and it listens whether or not Edge has decided
anything. This ADR therefore departs from an accepted statement, and it does
not settle that on its own. The argument for the departure is that the
second half of the sentence, "changes no authority", is the invariant that
matters, and the tripwire keeps it: it decides nothing, enforces nothing and
moves no traffic. A Deception piece that Edge directs (a redirect to a decoy)
would need Edge's enforcement path and stays out of scope. Whether an
undirected tripwire is acceptable under ADR-0015 is an owner decision (open
question 5), and accepting this ADR requires amending that sentence (see
"What would change on acceptance").

**Conflict with the Temporal Advantage handoff.**
[docs/temporal-advantage-handoff.md](../temporal-advantage-handoff.md), which
AGENTS.md makes the work-selection guide, says "Deception is bounded by Edge
approval" and defines Deception Lite as "Isolated minimal decoy and
observation, authorized by Edge" with "no escape or protected reachability".
The tripwire departs from both: the operator enables it, not Edge, and it is
reachable from the protected LAN by design, because that is where it
observes. The argument is the same as for ADR-0015 (it holds no authority and
moves no traffic), and it does not settle the conflict either. Both are part
of open question 5, and acceptance amends the handoff as well. The handoff
also says "No new runtime until individual ADR approval"; this ADR therefore
asks for no code, unit or prototype branch before acceptance (see "The
demo").

## Decision (proposed)

Nexus gets a **tripwire**: one TCP port on the gateway's own
protected-bridge address (on the pilot, `br0` at `172.16.0.254`) where no
service is offered. No legitimate client has a reason to connect there, so
any completed connection is a high-signal observation. The tripwire accepts
the connection, records who connected to which port, and closes it. It reads
no bytes and sends none. It does not redirect, block, throttle or answer.

That is the whole feature. It is Deception in the narrowest sense, a lure
that costs an intruder a probe and gives the defender a record, and it is
enough to show a Deception event travelling through intake, incident,
explanation, status, the UI and audit (auditd's chain, see "Audit
forwarding"), with the incident ledger's own chain behind it.

### In scope

- One socket unit, `azazel-tripwire.socket`, and one service,
  `azazel-tripwire.service`, under a new account `aztripwire`.
- A contact record sent to the existing intake over its Unix socket, as a
  third peer route beside `passive` and `gateway`.
- An incident of origin `nexus_tripwire`, a deterministic explanation, a
  status line and a UI row.
- A lifecycle record (`listening`, `refused`, `stopping`) written by the
  service into the incident ledger's chain, and a status line that takes the
  socket's own listening state from systemd, so the incident ledger's chain,
  auditd's chain and status together show when the port was open. See "Lifecycle and activation" for
  what each one proves and "Where the records go" for the stores.

### Out of scope

- Decoys with interaction: banners, fake shells, file systems, credentials,
  containers. (A fixed banner is an open question below, not part of this
  decision.)
- Network namespaces, decoy bridges, veth pairs, firewall tables, `nft` or
  `ip` calls of any kind.
- Any redirect. If Edge reports `redirect` with a `selected_decoy_port`,
  Nexus keeps showing it as "Edge would …" and acts on nothing. Making Edge
  actually redirect traffic to a tripwire port is Edge's work under its own
  enforcement path (Azazel-Edge#412), not this ADR's.
- The external AZ-06 Azazel-Deception host. It stays a separate product.
- Exposure tiers, activation approval v3, `deception_scope` in commissioning.
  Those remain retired, and `retired_residue` keeps refusing their residue.
- First light. The tripwire is disabled by preset, and the first-light run
  ([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)) is done with
  it disabled.
- Loop stage I4 and hardware gate HG-06. Their identifiers stay retired. If
  the tripwire needs a hardware gate, it gets a new identifier.

## Authority boundary

Edge's deterministic arbiter stays the only decision and enforcement
authority. The tripwire is an observer with a socket, nothing more:

- It changes no host state outside its own process. It holds no capability,
  calls no firewall or routing tool and has no stop or start method over any
  other unit.
- A contact opens an observation incident. Its transitions use their own
  event type namespace (`nexus.tripwire.*`, never `edge.incident.*`) and
  carry no severity, no `edge_would` and no `sid` (see "Event schema
  sketch"). The UI shows "Edge decision: none reported" unless an Edge event
  for the same source exists, in which case it shows Edge's words for it.
- The explanation says what was seen and that nothing was blocked. It never
  says "contained", "blocked" or "attack". A contact is a contact.
- Intake's observe-only check on Edge events (`EDGE_NOT_OBSERVE_ONLY`) is
  unchanged. Tripwire records never pass through `parse_edge_line`:
  `receive()` dispatches on the connection's route before parsing (see
  "Intake capacity").
- A tripwire incident is never sent to M.I.O. (`mio.advise`). M.I.O.'s fast
  assessment is written around an Edge decision (`edge_would`,
  `most_severe`), and a Nexus-made observation must not be dressed as one.
  The explainer uses the deterministic template below and nothing else.

## Privileges

The pattern is close to the read-only UI's (U5): systemd listens, the
service only accepts on the sockets it is handed. It differs from U5 in one
way: the service starts together with its socket, not on the first
connection (see "Lifecycle and activation").

| Unit | Settings that matter |
| --- | --- |
| `azazel-tripwire.socket` (vendor unit) | no `ListenStream=` and no `IPAddressAllow=` (they come from the operator's drop-in, see "Where the address comes from"), `BindToDevice=br0`, `FreeBind=no`, `Accept=no`, `Backlog=16`, `IPAddressDeny=any`; `[Unit]`: `DefaultDependencies=no`, `Requires=sysinit.target`, `After=sysinit.target`, `Before=shutdown.target`, `Conflicts=shutdown.target`, `Wants=network-online.target`, `After=network-online.target`, and no `Before=sockets.target`; `[Install] WantedBy=multi-user.target` (not `sockets.target`, see "Boot ordering"), preset `disable`, disabled but not masked by the installer |
| `azazel-tripwire.socket.d/listen.conf` (operator drop-in) | exactly one `ListenStream=<address>:<port>` and one `IPAddressAllow=<protected prefix>`, nothing else; written by the operator, not by any product unit |
| `azazel-tripwire.service` | account `aztripwire`, no supplementary group except the intake socket's group, `address_families=("AF_UNIX",)`, `PrivateNetwork=yes`, empty capability bounding set, no writable path (no runtime directory, no state directory), `MemoryMax=64M`, `TasksMax=8`, `LimitNOFILE=64`, `[Unit]`: `BindsTo=azazel-tripwire.socket`, `After=azazel-tripwire.socket azazel-edge-intaked.service` (ordering only, no `Wants=` or `Requires=` on intake), `StartLimitIntervalSec=1d`, `StartLimitBurst=1`; `[Service]`: `Restart=no`; `[Install] WantedBy=multi-user.target`, preset `disable`, disabled but not masked by the installer, not governed by a grant marker |

`StartLimitIntervalSec=` and `StartLimitBurst=` are `[Unit]` settings. The
current renderer writes `ServiceProfile.extra` into `[Service]`, where systemd
would not apply them and the default 10-second interval would hold, so the
refusal rule below would never close the port. The implementation therefore
adds a `[Unit]` start-limit field to `ServiceProfile` (or a tripwire-specific
renderer), and `_check_tripwire_unit` and a rendered-text test assert that
both lines appear under `[Unit]` and nowhere else.

Both units are disabled in the preset and **not masked** by the installer,
as U5's are: no activation pass would ever unmask an ungoverned unit, and the
operator enables them by hand. `install_platform.DISABLED_NOT_MASKED` and the
install plan's declared units gain both names, and the plan keeps refusing
any preset line that enables them.

`MaxConnections=` is deliberately absent: systemd applies it only with
`Accept=yes`, so with `Accept=no` it would bound nothing. (U5's socket carries
it with `Accept=no` too, where it is equally inert; that is not changed
here.)

Consequences for the hardening rules:

- No unit gains `AF_INET`, `AF_INET6` or `AF_PACKET`. The service accepts on
  an inherited socket, which `RestrictAddressFamilies=` does not filter, so
  the rule "no unit is allowed an internet address family" stays literally
  true. What changes is the claim that nothing in the product listens on a
  network: the socket unit does, on the protected bridge. The comment in
  `ServiceProfile.__post_init__` and `docs/runtime-boundary.md` must say so.
- No `CAP_SYS_ADMIN`, no `CAP_NET_ADMIN`, no `CAP_NET_BIND_SERVICE`, no root,
  no AppArmor profile name, no privileged `ExecStartPre`.
- Both vendor units are pinned whole by a `_check_tripwire_unit`, as
  `_check_ui_unit` pins U5. This is a **shape** check of what the product
  ships: a vendor socket unit with any `ListenStream=` or `IPAddressAllow=`
  line, no `BindToDevice=`, `FreeBind=yes`, default dependencies, or an
  install target or ordering other than the one in the table cannot be
  rendered, so it cannot be installed. It cannot check the real address,
  which does not exist at render time. Because the vendor unit has no
  `ListenStream=`, it cannot listen at all until the operator's drop-in
  exists, so a missing drop-in fails closed. `render_ui_socket` has no
  profile-driven `[Unit]` ordering, so the tripwire socket gets its own
  renderer.
- The runtime check is the control that binds the real address. At start
  the service reads the listener values (see "Where the address comes
  from"), requires `LISTEN_PID` to be its own pid and `LISTEN_FDS` to be
  exactly 1, then checks fd 3 with `getsockname` and `SO_BINDTODEVICE`: an
  IPv4 stream socket, bound to the configured address, on the configured
  port, on `br0`. If the check fails (`0.0.0.0`, loopback, the WAN, another
  port, a missing device binding, a count other than 1, missing or
  malformed listener values), the service does not accept, sends one
  `refused` record with a fixed reason code under the same retry budget as
  `listening`, and exits. It runs after the kernel has bound the socket,
  so it cannot prevent the fail-open window described under "After a
  refusal"; it detects it.
- No name collides with the retired residue (`azazel-decoy*`, `azdecoy`,
  `var/lib/azazel/decoy`, the `azazel_decoy` table), so the residue checks
  keep their meaning without exceptions.

## Lifecycle and activation

The service starts with its socket, not lazily on the first contact. The
operator enables and starts both units, and `BindsTo=` ties the service to the
socket, so stopping or disabling the socket stops the service. Consequences:

- **`listening`** is written once per service start, after the fd has
  passed the check and before the first `accept`. It proves that the checks
  passed for that start. Intake creates its own Unix listener only when it
  starts, and it is governed (it waits for the activation controller's grant
  marker), so the tripwire can be ready first. Two rules cover that. The
  service is ordered `After=azazel-edge-intaked.service` (ordering only; no
  loop unit gains a dependency on the tripwire). And the service holds
  `listening` and retries it, once a second for at most 60 seconds, before
  its first `accept`; connections that arrive meanwhile wait in the socket's
  backlog. If the budget runs out, it starts accepting anyway, counts the
  lost record in `lifecycle_dropped`, and carries that count on the next
  record intake does receive. A lost lifecycle record is therefore counted,
  not silent. It is not the start of the listening window: the
  kernel listens from the moment systemd binds the socket, which can be a
  moment earlier. The status line therefore takes "listening" from the
  socket unit's state as systemd reports it, and shows the latest
  `listening` record beside it. A socket that is active while its service is
  not running is never shown as "listening" (see the alert under "After a
  refusal"). No socket unit's
  state is read today: `operator_snapshots.OBSERVED_UNITS` lists services
  only, and the same tuple is the read allowlist `_STATE_READ_UNITS` in
  `systemd_bus.py`. The implementation adds `azazel-tripwire.socket` and
  `azazel-tripwire.service` to `OBSERVED_UNITS`, which widens that read
  allowlist by exactly these two names (still read-only). The units
  snapshot keeps `units-status/v1` and accepts the earlier name tuple as a
  legacy inventory, as it did when the gateway units were added
  (`GATEWAY_OBSERVED_UNITS`); the status goldens and the vectors change with
  it (see "Status and UI").
- **`stopping`** is written when the service receives `SIGTERM`, which
  `BindsTo=` delivers when the socket is stopped. Because the service is
  ordered after intake, systemd stops it before intake at shutdown, so an
  ordinary reboot does not lose `stopping` to the ordering. The send is
  bounded by the unit's stop timeout and is not retried after it. A start
  without a matching `stopping` therefore means only that the record did
  not arrive: a crash, a `SIGKILL`, or intake being down or restarting at
  that moment. It is not by itself proof of a crash. The socket's state in
  status says whether the port is still open.
- **After a refusal.** The service exits after one `refused` record. Because
  the socket is still listening, systemd would start the service again on the
  next connection. `StartLimitBurst=1` within `StartLimitIntervalSec=1d`
  makes that second start fail the start limit; systemd then puts the socket
  into the failed state (`service-start-limit-hit`) and closes the listening
  port. So a refusal costs one `refused` record per day, and the port closes
  at the next connection after the refusal, not at the refusal itself.
  Until that connection, the socket stays bound to whatever address it was
  given, which in the cases this check exists for is a wildcard, the WAN,
  loopback or a socket with no device binding, and the kernel completes
  handshakes into its backlog. That is a fail-open window. Nexus may not
  stop a unit (AGENTS.md), so it does not close the window itself. Instead,
  status shows any socket that is active while its service is not running
  as **socket still bound, service not running**, a distinct operator alert
  telling the operator to stop the socket, never as a generic mismatch.
  The alert does not depend on the `refused` record arriving: with
  `BindsTo=`, that state arises only after the service exited (a refusal or
  a crash), and in both the socket listens without the checks. When a
  `refused` record for the latest start did arrive, the alert names its
  reason. The operator stops it, fixes the
  unit and clears it by hand (`systemctl reset-failed`). Nexus never
  restarts or repairs it. The same limit means an ordinary manual restart
  within a day also needs
  `systemctl reset-failed azazel-tripwire.service azazel-tripwire.socket`
  first; for a tripwire that is acceptable.
- **Restarts within one boot** give each start its own `start_id` (systemd's
  `$INVOCATION_ID`), so `(boot_id, start_id, seq)` is unique even though
  `seq` restarts at 0. The service keeps nothing on disk.
- **Boot ordering.** `BindToDevice=br0` makes systemd wait for the `br0`
  device, not for the address on it. A socket pulled in by `sockets.target`
  early in boot could try to bind `172.16.0.254` before the address exists,
  fail with `EADDRNOTAVAIL`, and take the service down with it through
  `BindsTo=`, so an enabled tripwire would be closed after every reboot. The
  socket is therefore wanted by `multi-user.target` and ordered after
  `network-online.target`. The `[Install]` target alone does not move it:
  a socket unit with default dependencies is ordered `Before=sockets.target`
  whatever its `WantedBy=` says, which would put `network-online.target`
  before `sockets.target` and make `basic.target`, and every loop unit,
  wait for the network (or form a cycle with a wait-online service that is
  ordered after `basic.target`). The socket therefore sets
  `DefaultDependencies=no` and states the replacements listed in the table,
  so no loop unit gains an ordering on the tripwire or on
  `network-online.target`. On the pilot, "online" has to mean that `br0`
  carries its static address (for example `systemd-networkd-wait-online`
  for `br0`, or the equivalent for the gateway's network setup); the
  implementation PR states which, and checks with `systemd-analyze verify`
  that the ordering makes no cycle. `FreeBind=yes` was considered and
  rejected: it would let the socket report "listening" while the address is
  not on the host, which is exactly the false state status must not show.
  If the address is still missing, the socket fails and status shows it as
  failed; nothing retries it. The demo includes a reboot (step 10).

### Where the address comes from

The address, port and protected prefix come from the operator, never from a
default the product chose, and are never written into a vendor unit. Units
are rendered statically in the repository, before install and before
commissioning, so a value entered on the host cannot be in them. Two
operator-written files carry it, both written by hand with the operator's
own privileges, so no product unit, the activation controller included,
gains a write path into `/etc/systemd` or `/etc/azazel`:

- the socket drop-in `/etc/systemd/system/azazel-tripwire.socket.d/listen.conf`
  (table above). The tripwire is not a governed unit, so
  `activation_unit_files`' refusal of drop-ins on governed units does not
  apply to it. The directory names that rule consults for a governed
  service (`<unit>.d/`, the dashed prefix forms ending in `.service.d/`,
  `service.d/`) never name a socket's drop-in, so the two do not meet. The
  implementation PR adds a test that pins this.
- a read-only values file `/etc/azazel/tripwire-listener.json`
  (`root:root`, 0644) with exactly `address`, `port` and `prefix`. The
  service reads it at start for its fd check; intake reads it at start for
  the record validation below. If it is missing or malformed, the service
  refuses (`listener_config_invalid`) and intake refuses every tripwire
  record.

The two files can disagree, and that is caught at runtime: a drop-in that
binds something else fails the fd check against the values file.

These files are not signed. The gateway commissioning of
[ADR-0018](0018-gateway-observation.md) signs interface selectors, the
bridge name and the operating scope (`management_path: "protected_lan"`),
but no IPv4 address or prefix, and it leaves network provisioning to the
Debian gateway setup. A signed source would be an operator-signed listener
address and protected prefix in a new gateway proposal version, decided by
its own ADR, keeping [commissioning §4](../commissioning.md) (roles and
values come from the operator, never from an autoconfigured address); the
values file would then be generated from it rather than typed. Whether the
research demo may use the unsigned operator files first, or must wait for
the signed field, is open question 6.

Against the zero-trust checklist: the controls that make an attack
*impossible* rather than tedious are that the service reads no bytes (no
parser to attack, nothing secret to keep), has no internet family, no
capability and no writable path, and that the socket is bound to one
address on one device. The rate limits below are friction, not the defence.
Intake authenticates the sender by `SO_PEERCRED` uid, a kernel-attested
identity, with no static key.

## Event schema sketch

Tripwire to intake, one JSON line per contact record, at most 1 KiB:

```json
{
  "schema": "azazel-nexus/tripwire-contact/v1",
  "boot_id": "<this boot>",
  "start_id": "<$INVOCATION_ID of this service start>",
  "seq": 42,
  "observed_at": 1765420800.125,
  "listener": {"address": "172.16.0.254", "port": 2323, "transport": "tcp"},
  "peer": {"address": "172.16.0.37", "port": 51544},
  "contacts": 1,
  "bytes_read": 0,
  "dropped_since_last": 0
}
```

- `contacts` aggregates repeated connections from one peer to one port
  within a 10-second window into one record, so a port scan or a retry loop
  costs one line, not hundreds.
- `bytes_read` is always 0 in this design. It is in the schema so a reader
  refuses any other value until a later ADR allows reading.
- `dropped_since_last` counts contacts lost because intake was unreachable
  or the service's own send budget was spent. The service keeps nothing on
  disk; a loss is counted, not hidden.
- **Send budget.** The service sends at most 5 records per second, as a
  token bucket with a burst of 20, counted over the whole service (not per
  peer), so a host that claims many addresses in the protected prefix and
  slips past the per-(peer, port) aggregation still cannot raise the send
  rate. Lifecycle records are not debited.
- No MAC address, no hostname, no payload. The peer's IP is recorded as the
  kernel reported it, which on a LAN is attribution "as seen", not proof.

Lifecycle, same route:

```json
{"schema": "azazel-nexus/tripwire-state/v1", "boot_id": "...",
 "start_id": "...", "seq": 0,
 "observed_at": 1765420790.0, "state": "listening",
 "port": 2323, "reason": null, "lifecycle_dropped": 0}
```

`state` is one of `listening`, `refused` (with a fixed `reason` code such as
`wildcard_address`, `wrong_device`, `unlisted_port`, `fd_count_mismatch`,
`listener_config_invalid`) or `stopping`. `port` is always the configured
port from the values file, never the port the socket happens to be bound
to; on a refusal the actual binding is conveyed by `reason` alone. When the
values file itself could not be read (`listener_config_invalid`), `port` is
`null`. Intake treats `(boot_id, start_id, seq)` as the record's
identity; `(boot_id, seq)` alone is not unique.

Intake side: the route is chosen by peer uid (`aztripwire`), exactly as
`passive` and `gateway` are now. The uid proves only which account sent the
line, so a service edited on the host could send anything. The parser
therefore checks every record before it is stored or used.

**Intake validation.** A tripwire record is accepted only if all of these
hold:

- The line is at most 1 KiB and is one JSON object whose key set is exactly
  the one of its schema (contact or state); nested `listener` and `peer`
  objects likewise.
- `listener.address` and `peer.address` are canonical IPv4 literals, parsed
  with `ipaddress` and equal to their own canonical form.
- `listener.address` and `listener.port` on a contact record equal the
  address and port of the values file; `transport` is `"tcp"`.
- On a state record, `port` equals the values file's port, except that it
  is `null` exactly when `state` is `refused` and `reason` is
  `listener_config_invalid`. A `refused` record is never rejected because
  the socket was bound elsewhere; that is what it reports.
- `peer.address` lies inside the values file's protected prefix.
- `seq`, `contacts`, `dropped_since_last`, `lifecycle_dropped` and the ports
  are integers (not booleans) within fixed bounds, non-negative, ports in
  1–65535, `contacts` at least 1; `bytes_read` is exactly 0.
- `observed_at` is a finite number; `boot_id` and `start_id` match their
  fixed formats.
- `state` is one of `listening`, `refused`, `stopping`; `reason` is drawn
  from a closed enum when `state` is `refused` and is `null` otherwise.

A record failing any rule is refused and counted, never stored as evidence
and never displayed. The explanation template, the UI and the incident key
use only values that have passed these checks.

**Where the records go.** Today's evidence store (`EvidenceStore` in
`edge_intaked.py`) is a set of plain daily segments, not a chain: each record
is `{event, digest, received_at}` around an `EdgeEvent`, with no route field.
The only chained store is the incident ledger (`IncidentLedger`), which holds
incident transitions. So:

- A contact line goes into the evidence store as its own record type (a
  tripwire record beside `EvidenceRecord`, unchained, with its per-record
  digest). It is not claimed to be chained.
- The incident transitions it causes go into the incident ledger's chain
  under `nexus.tripwire.{opened,updated,closed}`, with `first_evidence` and
  `latest_evidence` pointing at the contact records' digests. That is how a
  contact becomes verifiable through the chain.
- A lifecycle record (`listening`, `refused`, `stopping`) goes into the
  incident ledger's chain as `nexus.tripwire.state`. It opens no incident.

Older readers refuse these rows (`incident_explain.read_transition` accepts
only `edge.incident.*`), so the strict readers, the ledger and the handoff
change in the same PR as the writer.

**Transition schema.** A `nexus.tripwire.*` transition has `incident_id`,
`src_ip`, `target_port`, `count`, `first_seen`, `last_seen`, `last_update`,
`first_evidence`, `latest_evidence`, and `reason` on close. It has no `sid`,
`edge_would`, `technique_ids`, `most_severe`, `attack_type`, `category`
or `policy_reason`: the fields are absent, not `null` and not a sentinel.
The handoff labels its section `"authority": "nexus_observation"`, never
`edge_observation`, and computes no severity summary over it.

**Intake framing and capacity.** Intake's framing is kept: one line per
connection, the line ended by `\n` and the connection by EOF, a second line
refused, and `READ_DEADLINE_S` for an unfinished connection. The tripwire
opens one connection per record, as Edge's forwarder does. What changes in
`receive()` is the dispatch once the line is complete: on the tripwire
route it calls the tripwire parser instead of `parse_edge_line`, and skips
the `_ready_state` and acquisition checks (see "Readiness"). Intake's accept
loop is one listener whose batch size (`LISTEN_BACKLOG`), inline budget
(`MAX_INLINE`) and reader slots (`max_connections`) are shared by every
route, so tripwire traffic could take slots Edge's lines need. Intake
therefore gives the tripwire route at most one concurrent reader slot: a
connection from `aztripwire` that arrives while another is open is closed
at once and counted, and the service sends its records one at a time.
Together with the send budget above, the tripwire can take at most one
reader slot at a time and about 5 connections per second (plus its few
lifecycle records) from intake.

- **A separate tracker and budget.** Tripwire incidents live in their own
  tracker, not in Edge's. Its key is `(peer address, "nexus_tripwire",
  listener port)`, so the first element is the source address, as the
  existing tracker's per-source count and `src_ip` field assume. It uses the
  existing idle close (`INCIDENT_IDLE_S`) but its own opening budget (a
  global and a per-peer cap per minute, values set in the implementation PR).
  Edge's ordinary and severe incident-opening budgets are never debited by a
  tripwire contact. That separates the incident budgets only. Intake's
  reader capacity is still shared, and the bound on what the tripwire takes
  of it is the one reader slot and the send budget above, not zero.
- **No severity.** A tripwire row has no `most_severe` field at all, never a
  `null` or a sentinel number. Status, the handoff and the UI aggregate
  severity over Edge rows only, and show tripwire rows under their own
  heading, so nothing reads a tripwire row as a Nexus-chosen severity.
- **Readiness.** The tripwire route is not a passive acquisition, so it
  carries no acquisition route or epoch and is not gated by intake's
  `_ready_state` observation check. It is gated by the peer uid alone, and
  its rows carry no acquisition fields.

**Explainer.** The explainer reads every incident ledger row with
`read_transition`, which today counts anything not `edge.incident.*` as
`transition_refused`. With the tripwire it handles three shapes:
`edge.incident.*` as now; `nexus.tripwire.{opened,updated,closed}` with the
template below, never sent to `mio.advise`, never entered in
`audit_severities`; and `nexus.tripwire.state`, which it reads, verifies
with the chain and forwards to audit, but which opens no row and no
explanation.

**Audit forwarding.** The last loop stage is auditd's chain, and today only
`edge.incident.{opened,escalated,closed}` reach it, with a schema that
requires `most_severe` and `edge_would`. The tripwire gets its own types in
`auditd.EVENT_SCHEMAS`:

- `nexus.tripwire.opened` and `nexus.tripwire.closed`: `incident_id`,
  `target_port`, `count`, `occurred_at`, and `reason` on close. No
  `most_severe`, no `edge_would`, no `technique_count`, no peer address.
- `nexus.tripwire.state`: `state`, `reason`, `port`, `occurred_at`.

They are accepted only from the explainer's uid, as `edge.incident.*` is,
and are counted in their own per-day bucket, never in the incident
severe frame (`_severe`, `_incidents_by_day`). The explainer forwards
`opened`, `closed` and every `state` row; `updated` is not forwarded (there
is no severity drop to escalate on). `handoff.INCIDENT_AUDIT_TYPES` and the
fixed vocabulary gain the three names.

Explanation (deterministic template, no model):

> A host on the protected LAN (172.16.0.37) connected to port 2323 on the
> gateway, where no service is offered. Nexus recorded the contact and
> closed the connection. Nothing was blocked. Edge decision for this host:
> none reported.

Status and UI: a tripwire line (socket state, listening port, contacts this
boot, last contact, refusals, drops, lost lifecycle records, and the
"refused, socket still bound" alert). Under ADR-0007 D6 this is a new
additive section of `status-view/4`, so the read model keeps its version,
and `operator-view/3` (the cognition section) is not touched. The units
snapshot keeps `units-status/v1` with the earlier name tuple accepted as a
legacy inventory (see "Lifecycle and activation"). The implementation
regenerates the status goldens and adds a `history` entry with the reason to
`tests/vectors/digests.json`.

## The demo, step by step

The demo is conditional on acceptance. No unit, service or prototype
branch for it exists before the owner accepts this ADR, and the owner has
not authorised runtime code ahead of acceptance. After acceptance, and with the
address source the owner chose under open question 6, the build is installed by the product's own
procedure, and nothing in this list is run on the pilot until the owner says
so.

Setup on the 8 GiB pilot (Debian 13, WAN plus `br0` with the protected wired
port and the Wi-Fi AP), running the observe-only loop as first light leaves
it. The operator has written the listener drop-in and the values file (see
"Where the address comes from"), or the signed field exists, as the owner
chose under open question 6.

0. Firewall precondition. The gateway's nft ruleset belongs to the
   enforcement side (Edge and the gateway setup), not to Nexus. Before
   step 1, confirm from the existing ruleset that `br0` input accepts TCP
   2323, and record the rule. If it does not, the change is made through
   Edge's or the gateway's own procedure by whoever owns it, never by Nexus
   and never by hand outside that procedure, and only with the owner's
   authorisation. If that cannot happen, stop the demo and return to the
   owner. Any such change happens before step 1, so the baseline includes
   it.
1. Record the baseline: `nft list ruleset` and `ip route` output saved, the
   nft counters of the `br0` accept rule for 2323 and of the WAN input
   policy or drop rule noted, and `azazel-nexus status` showing the tripwire
   as disabled.
2. The operator enables the tripwire: `systemctl enable --now
   azazel-tripwire.socket azazel-tripwire.service`. If the service has
   already started once in the same day (a rehearsal or a retry of this
   step), run `systemctl reset-failed azazel-tripwire.service
   azazel-tripwire.socket` first, or the start limit refuses the start.
   Nexus opens nothing in
   the firewall. The service starts with the socket and checks its fd.
   Status now shows "tripwire listening on 2323 (protected LAN)" from the
   socket's state, and the incident ledger's chain has a
   `nexus.tripwire.state` record `listening` for this start.
3. The phone joins the AP and gets a protected address by DHCP.
4. On the phone, open `http://172.16.0.254:2323/` in a browser, or run a
   port scan of the gateway with a scanner app. The browser shows a failed
   connection. Nothing was served.
5. Within a few seconds `azazel-nexus status` shows one contact from the
   phone's address, and the UI shows a `nexus_tripwire` incident with the
   explanation above. A scan shows up as one incident with a contact count,
   not a burst of rows.
6. If Edge's Suricata on `br0` also raised an event for the same source, the
   incident view shows Edge's decision in Edge's words ("Edge would …").
   Nexus did not act on it.
7. Audit: verify auditd's chain and show the `nexus.tripwire.state`
   (`listening`) and `nexus.tripwire.opened` entries in it. Then verify the
   incident ledger's chain and show the matching transition, and the
   contact record in the evidence store whose digest the transition's
   `first_evidence` names (the evidence store itself is not chained). Then show that `nft list ruleset` and `ip route` match the
   baseline from step 1. This is the part of the demo that shows the
   authority boundary.
8. Negative checks. For each, note the nft counters from step 1 before and
   after, so the record says where the packet stopped. (a) From a host on
   the WAN side, connect to the gateway's WAN address on 2323: no accept,
   nothing recorded. This alone proves little, because the socket is not
   bound there. (b) From a WAN-side host with a static route to the
   protected prefix via the gateway's WAN address, connect to
   `172.16.0.254:2323`. Expect no accept and no record. If the WAN drop
   counter rose, the firewall stopped the packet before the socket layer,
   and the check shows only the combined result of firewall and socket; it
   says nothing about `BindToDevice=br0` or `IPAddressAllow=` and must be
   recorded that way. To test the socket's own confinement (Linux's weak
   host model would otherwise deliver that packet locally), the owner may
   authorise a temporary WAN-side accept for 2323, added and removed through
   the enforcement side's procedure as in step 0, never by Nexus. With it in
   place, the accept counter rises, the packet reaches the socket layer, and
   the expected result is a reset or a silent drop with no accept and no
   record. After removal, the ruleset must match the baseline again.
   (c) Optionally, from a source address outside the protected prefix on
   `br0`, which exercises `IPAddressAllow=`. The same rule applies: if
   `rp_filter` or the firewall dropped the packet (the `br0` accept counter
   did not rise), the check says nothing about `IPAddressAllow=`.
9. Disable again (`systemctl disable --now azazel-tripwire.socket
   azazel-tripwire.service`). Stopping the socket stops the service through
   `BindsTo=`, the incident ledger's chain has a `stopping` record, and
   status shows the tripwire as disabled from the socket's state.
10. Boot check, run before step 9 (while the tripwire is still enabled):
    reboot and confirm that the socket is active (not failed), the service
    is running, the previous boot's `stopping` record is in the chain, and a
    new `listening` record with the new `boot_id` is in the chain. (A reboot
    resets the start limit. If the check has to run after step 9 instead,
    re-enable with `systemctl enable` without `--now` and reboot directly.)

What this demo shows is the loop and the boundary. It does not show that the
tripwire catches real intruders, and nobody should describe it that way.

## Risks

- **A new listening surface on the protected LAN.** Every LAN host,
  including a compromised one, can reach it. Accept-and-close with no read
  keeps the surface to the kernel's TCP stack and one `accept` loop, but it
  is still a surface the product did not have.
- **Flooding.** A host can open connections as fast as it likes. The
  socket's `Backlog=16`, the service's single accept-and-close loop,
  `LimitNOFILE=64` and `TasksMax=8`, the 10-second aggregation, the send
  budget of 5 records per second, the single reader slot in intake and the
  tripwire's own opening budget bound the cost; the evidence store sees
  counts, not one row per SYN. These are friction, and the design relies on
  them only for resource use, not for safety. They bound, but do not remove,
  the tripwire's share of intake's reader capacity.
- **Benign contacts.** Network inventory apps, a phone's own service
  discovery, or an administrator's scan will trip it. The explanation says
  "contact", not "attack", for that reason.
- **Fingerprinting.** A port that accepts and closes at once is easy to
  recognise as a tripwire. For a concept demo that is acceptable; it is the
  main argument for the banner question below.
- **Firewall dependency.** The gateway's firewall must accept the port on
  `br0`. That ruleset belongs to the enforcement side: the accept is either
  already in it or added through Edge's or the gateway's own procedure,
  with the owner's authorisation, before the baseline (demo step 0). If it
  is missing and cannot be added that way, the demo stops and goes back to
  the owner. Nexus must not "fix" it.
- **Reading as authority.** A UI that puts tripwire incidents next to Edge
  decisions invites the reader to think Nexus judged the host. The copy
  rules in "Authority boundary" exist to prevent that, and the review should
  check the actual strings.
- **Scope pressure on first light.** The owner set first light as the only
  goal. The implementation, after acceptance, must not change first-light
  behaviour: preset `disable`, no new dependency of any loop unit on the tripwire, and no merge to `main`
  before acceptance and the owner's word on ordering against #478.
- **No signed address source yet.** The address and prefix come from two
  operator-written, unsigned files (see "Where the address comes from"). A
  wrong value there is caught only by the runtime fd check, after the
  kernel has bound the socket. A signed commissioning field would need its
  own ADR and a new gateway proposal version (open question 6). No address
  is hard-coded in a vendor unit, on any branch.

## Open questions for the owner

1. Fixed banner: send one constant line (for example an SSH-style version
   string) before closing, to make the port look like a service? It adds
   no read and no state, but it is the first byte the product ever sends to
   an untrusted host, and it imitates a real product.
2. Which port, and whether more than one. The sketch uses 2323 because it
   is commonly probed and not blocked by phone browsers. This ADR allows
   exactly one port. More ports would change the unit pin, the fd check and
   the record schema, and need an amendment.
3. Governed or not. This sketch follows the UI: operator-enabled, no grant
   marker. The alternative is to grant it through the activation pass like
   the loop units, which ties it to commissioning but adds a pass dependency.
4. Hardware gate. Whether the tripwire's confinement (reachable on `br0`
   only, never from the WAN) needs a new HG identifier before acceptance.
5. ADR-0015 and the handoff. Is a tripwire that Edge does not direct
   acceptable, given ADR-0015's "Deception, when it comes back, is directed
   by Edge decisions" and the Temporal Advantage handoff's "Deception is
   bounded by Edge approval" and "authorized by Edge … no protected
   reachability"? If yes, both are amended as below; if no, this ADR is
   rejected or waits for an Edge-directed design.
6. Address source. May the research demo use the operator-written drop-in
   and values file, unsigned, or must it wait for a signed listener address
   and prefix in a new gateway proposal version under its own ADR? The
   first is quicker; the second keeps every operator value behind a
   signature, as commissioning does today.

## What would change on acceptance

**AGENTS.md, "Removed: do not rebuild".** The first bullet becomes:

> - Do not add decoy, deception, exposure-tier or redirect code, units,
>   accounts or documents, except the tripwire of
>   ADR-0023 (`docs/adr/0023-deception-small-reintroduction.md`): one
>   unprivileged service, bound to its socket unit, that accepts on one port
>   of the protected bridge address, records the contact and closes. It
>   reads nothing, answers nothing and redirects nothing. Anything beyond
>   that needs its own ADR.

and a sentence is added after "Edge itself may still report a redirect
decision …": "A tripwire contact is an observation; Nexus shows it and acts
on nothing."

**AGENTS.md, ServiceProfile bullet.** Unchanged in substance (no
`CAP_SYS_ADMIN`, no root beyond the controller, no AppArmor profile). Add:
"Only `azazel-ui.socket` (loopback) and `azazel-tripwire.socket` (the
protected bridge address) listen; both hand the socket to an `AF_UNIX`-only
service."

**ADR-0012.** Status line gains: "Partly superseded by
[ADR-0023](0023-deception-small-reintroduction.md) (accepted YYYY-MM-DD):
a tripwire is reintroduced. The removal of the decoy design, I4, HG-06,
the exposure tier and approval v3 stands, and so does the residue check."
The body is not rewritten.

**ADR-0015.** This is an owner decision, not a pointer (open question 5).
If the owner accepts the undirected tripwire, the "What does not change"
sentence is amended to: "Deception, when it comes back, changes no
authority; a part that moves traffic (a redirect to a decoy) is directed by
Edge decisions. An undirected observer such as the tripwire of ADR-0023 is
allowed." The Deception open question gets a pointer: "First answer:
ADR-0023 (tripwire, not driven by Edge redirects)." The amendment is
recorded with its date; earlier text is not rewritten silently.

**docs/temporal-advantage-handoff.md.** Also an owner decision (open
question 5). If accepted, the Deception sentence of the target becomes
"Deception changes no authority; a part that moves traffic is bounded by
Edge approval", and the Deception Lite row gains: "An undirected,
operator-enabled tripwire on the protected bridge (ADR-0023) is allowed; it
is reachable from the protected LAN by design and holds no authority."

**Code and documents touched by the implementation**, for the next worker:
`runtime/src/azazel_nexus_runtime/hardening.py` (the profile, a socket
renderer of its own with `DefaultDependencies=no` and the explicit
`[Unit]` ordering, `_check_tripwire_unit` as a shape check, the `no_install` tuple in
`ServiceProfile.__post_init__` and its comment, the `SHARED_HARDENING`
comment "Nothing here listens on a network" and the overlap error text
"Nothing in this product listens on a network", the `[Unit]` start-limit
field and its renderer, and the lifecycle-settings tests that today allow
such settings only for the bootstrap pair),
`tools/render_units.py`
output, `packaging/azazel-nexus.preset` (both units `disable`),
`runtime/src/azazel_nexus_runtime/install_platform.py` (both units in the
declared units and in `DISABLED_NOT_MASKED`, still refused as `enable`) with
its install-plan tests, `packaging/install.sh` (the `aztripwire` account and
a commented section that leaves both units unmasked, as for U5), a new
`runtime/src/azazel_nexus_runtime/tripwired.py` and a parser module under
`src/azazel_nexus/`, the peer route, the `aztripwire` uid lookup
(`main()`), the values-file read, the route dispatch in `receive()` (the
tripwire parser instead of `parse_edge_line`, no `_ready_state` or
acquisition check, framing and `READ_DEADLINE_S` unchanged), the per-route
reader cap in the accept loop, the tripwire
evidence record and `IncidentLedger` (the `nexus.tripwire.*` rows, kept out
of the severe-reserve logic) in `edge_intaked.py`, the separate incident
tracker and its budget in `edge_intake.py`,
`src/azazel_nexus/incident_explain.py` (`read_transition` and `FIELDS` for
the `nexus.tripwire.*` shape) and the explanation template,
`src/azazel_nexus/handoff.py` (the incident summary, which must not compute
severity over tripwire rows, the `nexus_observation` label, and
`INCIDENT_AUDIT_TYPES` with the fixed vocabulary),
`runtime/src/azazel_nexus_runtime/incident_explaind.py` (the three row
shapes, no `mio.advise` for tripwire rows, the audit forwarding rule),
`runtime/src/azazel_nexus_runtime/auditd.py` (the `nexus.tripwire.*`
schemas, explainer-uid acceptance, the separate per-day count outside the
severe frame), `runtime/src/azazel_nexus_runtime/mio_fast_assistance.py`
only to assert by test that it never receives a tripwire frame,
`src/azazel_nexus/ui_model.py`, `src/azazel_nexus/operator_snapshots.py`
(`OBSERVED_UNITS`, the legacy name tuple accepted under `units-status/v1`,
and the comment that calls the tuple "the packaged services"),
`runtime/src/azazel_nexus_runtime/systemd_bus.py` (`_STATE_READ_UNITS`
follows, and its comment changes the same way) and
`runtime/src/azazel_nexus_runtime/units_observe.py`, with their tests (the
invariant in `tests/unit/test_operator_snapshots.py` changes from "the
packaged services" to "the packaged services plus `azazel-tripwire.socket`"), the status read model with its goldens and
vectors, `docs/runtime-boundary.md` (the section "Nothing listens on a
network" and its `HG-01` wording), `docs/operator-ui.md` and
`docs/operations.md`.

`tests/unit/test_runtime_boundary.py` pins one adopted listener today
(`ADOPTED_LISTENER = "ui_serve.py"`) and scans the runtime for `AF_INET`. The
tripwire becomes a second adopted listener, pinned by its full path, not by
a basename that any file could share. It must still name no address family
for construction: it adopts fds with `socket.socket(fileno=fd)` and checks
the family from the adopted socket. How that check is written without the
scan flagging it (for example a comparison the test allows for this one
path, never a construction) is settled in the implementation PR's review,
and the exemption must not widen to any other module.
