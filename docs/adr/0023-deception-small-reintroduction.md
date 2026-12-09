# ADR-0023 · A small Deception: one tripwire port on the protected bridge

Status: **Proposed (2026-12-09).** Design only. Nothing here is implemented,
and nothing has run on the pilot machine. Until the owner accepts this ADR,
[AGENTS.md](../../AGENTS.md) "Removed: do not rebuild" and
[ADR-0012](0012-remove-deception.md) stay in force on `main`.

## Context

The owner decided on 2026-12-09 to bring Deception back "in a downsized form"
(小型化して導入), as personal research, with a concept demo targeted for
2026-12-11. [ADR-0015](0015-after-first-light-linked-loop.md) already names
Deception as part of the loop after first light and requires a design ADR
before any code. This is that ADR for the smallest useful piece.

The removed design (on `archive/pre-first-light`, see ADR-0012) needed a
network namespace, `CAP_SYS_ADMIN`, root units, four AppArmor profiles, the
`azdecoy` account, an exposure tier and approval v3. The current
`ServiceProfile` refuses every one of those, and this proposal keeps it that
way. It does not restore any file from the archive; the old documents were
read for their refusal rules only (no wildcard address, no loopback, a cap of
three listeners, never store what the attacker sends).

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

## Decision (proposed)

Nexus gets a **tripwire**: up to three TCP ports on the gateway's own
protected-bridge address (on the pilot, `br0` at `172.16.0.254`) where no
service is offered. No legitimate client has a reason to connect there, so
any completed connection is a high-signal observation. The tripwire accepts
the connection, records who connected to which port, and closes it. It reads
no bytes and sends none. It does not redirect, block, throttle or answer.

That is the whole feature. It is Deception in the narrowest sense, a lure
that costs an intruder a probe and gives the defender a record, and it is
enough to show a Deception event travelling through intake, incident,
explanation, status, the UI and the audit chain.

### In scope

- One socket unit, `azazel-tripwire.socket`, and one service,
  `azazel-tripwire.service`, under a new account `aztripwire`.
- A contact record sent to the existing intake over its Unix socket, as a
  third peer route beside `passive` and `gateway`.
- An incident of origin `nexus_tripwire`, a deterministic explanation, a
  status line and a UI row.
- A lifecycle record (`listening`, `refused`, `stopping`) written by the
  service, and a status line that takes the socket's own listening state from
  systemd, so the audit chain and status together show when the port was
  open. See "Lifecycle and activation" for what each one proves.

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
- A contact opens an observation incident. It carries no severity (the row's
  `most_severe` is `null`, see "Event schema sketch") and no `edge_would`; the UI shows "Edge decision: none reported" unless
  an Edge event for the same source exists, in which case it shows Edge's
  words for it.
- The explanation says what was seen and that nothing was blocked. It never
  says "contained", "blocked" or "attack". A contact is a contact.
- Intake's observe-only check on Edge events (`EDGE_NOT_OBSERVE_ONLY`) is
  unchanged. Tripwire records never pass through `parse_edge_line`.

## Privileges

The pattern is close to the read-only UI's (U5): systemd listens, the
service only accepts on the sockets it is handed. It differs from U5 in one
way: the service starts together with its socket, not on the first
connection (see "Lifecycle and activation").

| Unit | Settings that matter |
| --- | --- |
| `azazel-tripwire.socket` | `ListenStream=172.16.0.254:<port>` (one line per port, at most three, none of them 22 or the administration ports), `BindToDevice=br0`, `FreeBind=no`, `Accept=no`, `Backlog=16`, `IPAddressDeny=any`, `IPAddressAllow=<protected prefix>`, `WantedBy=sockets.target`, preset `disable` |
| `azazel-tripwire.service` | account `aztripwire`, no supplementary group except the intake socket's group, `address_families=("AF_UNIX",)`, `PrivateNetwork=yes`, empty capability bounding set, no writable path (no runtime directory, no state directory), `MemoryMax=64M`, `TasksMax=8`, `LimitNOFILE=64`, `BindsTo=azazel-tripwire.socket`, `After=azazel-tripwire.socket`, `Restart=no`, `StartLimitIntervalSec=1d`, `StartLimitBurst=1`, `[Install] WantedBy=multi-user.target`, preset `disable`, not governed by a grant marker |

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
- Both units are pinned whole by a `_check_tripwire_unit`, as
  `_check_ui_unit` pins U5. This is the primary binding control: a socket
  unit with a wildcard or loopback address, an unlisted port, more than three
  `ListenStream=` lines, or no `BindToDevice=` cannot be rendered, so it
  cannot be installed.
- The runtime check is defence in depth behind it, for a unit edited on the
  host after install. At start the service requires `LISTEN_PID` to be its
  own pid and `LISTEN_FDS` to equal the configured port count (never more
  than three), then checks every fd from 3 to `3 + LISTEN_FDS - 1` with
  `getsockname` and `SO_BINDTODEVICE`: an IPv4 stream socket, bound to the
  expected address, on a listed port, on `br0`. If any one fd fails
  (`0.0.0.0`, loopback, the WAN, an unlisted port, a missing device binding,
  a count mismatch), the service accepts on none of them, sends one `refused`
  record with a fixed reason code, and exits.
- No name collides with the retired residue (`azazel-decoy*`, `azdecoy`,
  `var/lib/azazel/decoy`, the `azazel_decoy` table), so the residue checks
  keep their meaning without exceptions.

## Lifecycle and activation

The service starts with its socket, not lazily on the first contact. The
operator enables and starts both units, and `BindsTo=` ties the service to the
socket, so stopping or disabling the socket stops the service. Consequences:

- **`listening`** is written once per service start, after every fd has
  passed the check and before the first `accept`. It proves that the checks
  passed for that start. It is not the start of the listening window: the
  kernel listens from the moment systemd binds the socket, which can be a
  moment earlier. The status line therefore takes "listening" from the
  socket unit's state as systemd reports it (the same way the UI's state is
  read), and shows the latest `listening` record beside it. A socket that is
  active while its service is not running is shown as a mismatch, not as
  "listening".
- **`stopping`** is written when the service receives `SIGTERM`, which
  `BindsTo=` delivers when the socket is stopped. A crash or `SIGKILL` writes
  nothing; the gap is visible as a start without a matching `stopping`, and
  the socket's state in status says whether the port is still open.
- **After a refusal.** The service exits after one `refused` record. Because
  the socket is still listening, systemd would start the service again on the
  next connection. `StartLimitBurst=1` within `StartLimitIntervalSec=1d`
  makes that second start fail the start limit; systemd then puts the socket
  into the failed state (`service-start-limit-hit`) and closes the listening
  port. So a refusal costs one `refused` record per day, the port closes, and
  status shows the socket as failed. The operator clears it by hand
  (`systemctl reset-failed`) after fixing the unit. Nexus never restarts or
  repairs it. The same limit means an ordinary manual restart within a day
  also needs `reset-failed`; for a tripwire that is acceptable.
- **Restarts within one boot** give each start its own `start_id` (systemd's
  `$INVOCATION_ID`), so `(boot_id, start_id, seq)` is unique even though
  `seq` restarts at 0. The service keeps nothing on disk.

Where the address comes from: for the demo the socket unit on the proto
branch carries the pilot's bridge address. Before acceptance the address
and the protected prefix must come from the signed gateway commissioning of
[ADR-0018](0018-gateway-observation.md) (protected LAN administration and
bridge scope), never from a default the product chose.

Against the zero-trust checklist: the controls that make an attack
*impossible* rather than tedious are that the service reads no bytes (no
parser to attack, nothing secret to keep), has no internet family, no
capability and no writable path, and that the socket is bound to one
address on one device. The rate limits below are friction, not the defence.
Intake authenticates the sender by `SO_PEERCRED` uid, a kernel-attested
identity, with no static key.

## Event schema sketch

Tripwire to intake, one JSON line per connection, at most 1 KiB:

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
  or the service's own budget was spent. The service keeps nothing on disk;
  a loss is counted, not hidden.
- No MAC address, no hostname, no payload. The peer's IP is recorded as the
  kernel reported it, which on a LAN is attribution "as seen", not proof.

Lifecycle, same route:

```json
{"schema": "azazel-nexus/tripwire-state/v1", "boot_id": "...",
 "start_id": "...", "seq": 0,
 "observed_at": 1765420790.0, "state": "listening",
 "ports": [2323], "reason": null}
```

`state` is one of `listening`, `refused` (with a fixed `reason` code such as
`wildcard_address`, `wrong_device`, `unlisted_port`, `fd_count_mismatch`)
or `stopping`. Intake treats `(boot_id, start_id, seq)` as the record's
identity; `(boot_id, seq)` alone is not unique.

Intake side: the route is chosen by peer uid (`aztripwire`), exactly as
`passive` and `gateway` are now. Intake writes each accepted line to the
existing hash-chained evidence ledger with `route: "tripwire"`, then feeds an
incident.

- **A separate table and budget.** Tripwire incidents live in their own
  tracker, not in Edge's. Its key is `(peer address, "nexus_tripwire",
  listener port)`, so the first element is the source address, as the
  existing tracker's per-source count and `src_ip` field assume. It uses the
  existing idle close (`INCIDENT_IDLE_S`) but its own opening budget (a
  global and a per-peer cap per minute, values set in the implementation PR).
  Edge's ordinary and severe budgets are never debited by a tripwire contact,
  so no volume of tripwire contacts can rate-limit an Edge incident.
- **No severity.** The row's `most_severe` is `null`, never a sentinel
  number. Status and the UI aggregate severity over Edge rows only, and show
  tripwire rows under their own heading, so nothing reads a tripwire row as
  a Nexus-chosen severity.
- **Readiness.** The tripwire route is not a passive acquisition, so it
  carries no acquisition route or epoch and is not gated by intake's
  `_ready_state` observation check. It is gated by the peer uid alone, and
  its rows carry no acquisition fields.

Explanation (deterministic template, no model):

> A host on the protected LAN (172.16.0.37) connected to port 2323 on the
> gateway, where no service is offered. Nexus recorded the contact and
> closed the connection. Nothing was blocked. Edge decision for this host:
> none reported.

Status and UI: a tripwire line (listening ports, contacts this boot, last
contact, refusals, drops). This changes the status read model, which is
pinned at `status-view/4` / `operator-view/3`; the implementation bumps the
version, regenerates the goldens and adds a `history` entry to
`tests/vectors/digests.json`.

## The demo, step by step

Setup on the 8 GiB pilot (Debian 13, WAN plus `br0` with the protected wired
port and the Wi-Fi AP), running the observe-only loop as first light leaves
it. The proto build is installed by the product's own procedure. Nothing in
this list is to be run until the owner says so.

1. Record the baseline: `nft list ruleset` and `ip route` output saved, and
   `azazel-nexus status` showing the tripwire as disabled.
2. The operator enables the tripwire: `systemctl enable --now
   azazel-tripwire.socket azazel-tripwire.service`. The gateway's own
   firewall must already accept TCP 2323 on `br0` input; Nexus does not open
   it. The service starts with the socket and checks its fds. Status now
   shows "tripwire listening on 2323 (protected LAN)" from the socket's
   state, and the audit chain has a `listening` record for this start.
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
7. Audit: run the existing chain verification and show the contact record,
   then show that `nft list ruleset` and `ip route` match the baseline from
   step 1. This is the part of the demo that shows the authority boundary.
8. Negative checks. (a) From a host on the WAN side, connect to the
   gateway's WAN address on 2323: refused by the kernel, nothing recorded.
   This alone proves little, because the socket is not bound there. (b) The
   check that matters: from a WAN-side host with a static route to the
   protected prefix via the gateway's WAN address, connect to
   `172.16.0.254:2323`. Linux's weak host model would deliver that packet
   locally; only `BindToDevice=br0` and `IPAddressAllow=` keep it from the
   tripwire. Expect no accept and no record. (c) Optionally, from a source
   address outside the protected prefix on `br0`, which exercises
   `IPAddressAllow=`: expect no accept and no record.
9. Disable again (`systemctl disable --now azazel-tripwire.socket
   azazel-tripwire.service`). Stopping the socket stops the service through
   `BindsTo=`, the audit chain has a `stopping` record, and status shows the
   tripwire as disabled from the socket's state.

What this demo shows is the loop and the boundary. It does not show that the
tripwire catches real intruders, and nobody should describe it that way.

## Risks

- **A new listening surface on the protected LAN.** Every LAN host,
  including a compromised one, can reach it. Accept-and-close with no read
  keeps the surface to the kernel's TCP stack and one `accept` loop, but it
  is still a surface the product did not have.
- **Flooding.** A host can open connections as fast as it likes. The
  socket's `Backlog=16`, the service's single accept-and-close loop with its
  own budget, `LimitNOFILE=64` and `TasksMax=8`, the 10-second aggregation
  and the tripwire's own opening budget in intake bound the cost; the evidence ledger sees counts,
  not one row per SYN. These are friction, and the design relies on them only
  for resource use, not for safety.
- **Benign contacts.** Network inventory apps, a phone's own service
  discovery, or an administrator's scan will trip it. The explanation says
  "contact", not "attack", for that reason.
- **Fingerprinting.** A port that accepts and closes at once is easy to
  recognise as a tripwire. For a concept demo that is acceptable; it is the
  main argument for the banner question below.
- **Firewall dependency.** The gateway's firewall must accept the port on
  `br0`. If the operator forgets, the demo shows nothing, and Nexus must not
  "fix" it.
- **Reading as authority.** A UI that puts tripwire incidents next to Edge
  decisions invites the reader to think Nexus judged the host. The copy
  rules in "Authority boundary" exist to prevent that, and the review should
  check the actual strings.
- **Scope pressure on first light.** The owner set first light as the only
  goal. This branch must not change first-light behaviour: preset `disable`,
  no new dependency of any loop unit on the tripwire, and no merge to `main`
  before acceptance and the owner's word on ordering against #478.
- **Hard-coded address in the prototype.** Acceptable on the proto branch
  only; acceptance requires the address from signed commissioning.

## Open questions for the owner

1. Fixed banner: send one constant line (for example an SSH-style version
   string) before closing, to make the port look like a service? It adds
   no read and no state, but it is the first byte the product ever sends to
   an untrusted host, and it imitates a real product.
2. Which ports. The sketch uses 2323 because it is commonly probed and not
   blocked by phone browsers. Up to three are allowed.
3. Governed or not. This sketch follows the UI: operator-enabled, no grant
   marker. The alternative is to grant it through the activation pass like
   the loop units, which ties it to commissioning but adds a pass dependency.
4. Hardware gate. Whether the tripwire's confinement (reachable on `br0`
   only, never from the WAN) needs a new HG identifier before acceptance.
5. ADR-0015. Is a tripwire that Edge does not direct acceptable, given
   ADR-0015's "Deception, when it comes back, is directed by Edge decisions"?
   If yes, that sentence is amended as below; if no, this ADR is rejected or
   waits for an Edge-directed design.

## What would change on acceptance

**AGENTS.md, "Removed: do not rebuild".** The first bullet becomes:

> - Do not add decoy, deception, exposure-tier or redirect code, units,
>   accounts or documents, except the tripwire of
>   ADR-0023 (`docs/adr/0023-deception-small-reintroduction.md`): one
>   unprivileged service, bound to its socket unit, that accepts on up to three ports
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

**Code and documents touched by the implementation**, for the next worker:
`runtime/src/azazel_nexus_runtime/hardening.py` (the profile, socket
rendering, `_check_tripwire_unit`, the `no_install` tuple in
`ServiceProfile.__post_init__` and its comment, the `SHARED_HARDENING`
comment "Nothing here listens on a network" and the overlap error text
"Nothing in this product listens on a network"), `tools/render_units.py`
output, `packaging/azazel-nexus.preset` (both units `disable`),
`packaging/install.sh` (the `aztripwire` account), a new
`runtime/src/azazel_nexus_runtime/tripwired.py` and a parser module under
`src/azazel_nexus/`, the peer route and the `aztripwire` uid lookup in
`edge_intaked.py` (`main()`), the separate incident tracker and its budget
in `edge_intake.py`, the explanation template, the status read model with
its goldens and vectors, `docs/runtime-boundary.md` (the section "Nothing
listens on a network" and its `HG-01` wording), `docs/operator-ui.md` and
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
