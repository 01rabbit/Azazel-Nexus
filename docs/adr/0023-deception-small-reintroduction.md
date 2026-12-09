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
- A lifecycle record (started, refused, stopped) so the audit chain shows
  when the tripwire was listening.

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
- A contact opens an observation incident. It carries no severity chosen by
  Nexus and no `edge_would`; the UI shows "Edge decision: none reported" unless
  an Edge event for the same source exists, in which case it shows Edge's
  words for it.
- The explanation says what was seen and that nothing was blocked. It never
  says "contained", "blocked" or "attack". A contact is a contact.
- Intake's observe-only check on Edge events (`EDGE_NOT_OBSERVE_ONLY`) is
  unchanged. Tripwire records never pass through `parse_edge_line`.

## Privileges

The pattern is the read-only UI's (U5): systemd listens, the service only
accepts on the socket it is handed.

| Unit | Settings that matter |
| --- | --- |
| `azazel-tripwire.socket` | `ListenStream=172.16.0.254:<port>` (one line per port, at most three, none of them 22 or the administration ports), `BindToDevice=br0`, `FreeBind=no`, `Accept=no`, `Backlog=16`, `MaxConnections=16`, `IPAddressDeny=any`, `IPAddressAllow=<protected prefix>`, `WantedBy=sockets.target`, preset `disable` |
| `azazel-tripwire.service` | account `aztripwire`, no supplementary group except the intake socket's group, `address_families=("AF_UNIX",)`, `PrivateNetwork=yes`, empty capability bounding set, no writable path (no runtime directory, no state directory), `MemoryMax=64M`, `TasksMax=8`, `LimitNOFILE=64`, no `[Install]` section, not governed by a grant marker |

Consequences for the hardening rules:

- No unit gains `AF_INET`, `AF_INET6` or `AF_PACKET`. The service accepts on
  an inherited socket, which `RestrictAddressFamilies=` does not filter, so
  the rule "no unit is allowed an internet address family" stays literally
  true. What changes is the claim that nothing in the product listens on a
  network: the socket unit does, on the protected bridge. The comment in
  `ServiceProfile.__post_init__` and `docs/runtime-boundary.md` must say so.
- No `CAP_SYS_ADMIN`, no `CAP_NET_ADMIN`, no `CAP_NET_BIND_SERVICE`, no root,
  no AppArmor profile name, no privileged `ExecStartPre`.
- The unit is pinned whole by a `_check_tripwire_unit`, as `_check_ui_unit`
  pins U5.
- At start the service checks fd 3 with `getsockname` and `SO_BINDTODEVICE`:
  an `AF_INET` stream socket, bound to the expected address, on a listed
  port, on `br0`. Anything else (`0.0.0.0`, loopback, the WAN, an unlisted
  port, a missing device binding) is refused, recorded as `tripwire_refused`
  with a fixed reason code, and the service exits.
- No name collides with the retired residue (`azazel-decoy*`, `azdecoy`,
  `var/lib/azazel/decoy`, the `azazel_decoy` table), so the residue checks
  keep their meaning without exceptions.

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
{"schema": "azazel-nexus/tripwire-state/v1", "boot_id": "...", "seq": 0,
 "observed_at": 1765420790.0, "state": "listening",
 "ports": [2323], "reason": null}
```

`state` is one of `listening`, `refused` (with a fixed `reason` code such as
`wildcard_address`, `wrong_device`, `unlisted_port`) or `stopping`.

Intake side: the route is chosen by peer uid (`aztripwire`), exactly as
`passive` and `gateway` are now. Intake writes each accepted line to the
existing hash-chained evidence ledger with `route: "tripwire"`, then feeds an
incident keyed by `(origin "nexus_tripwire", peer address, listener port)`
with the existing idle close (`INCIDENT_IDLE_S`) and the existing per-source
opening budgets. Tripwire incidents count as ordinary, never severe, so a
flood of contacts cannot take the severe allowance Edge events rely on.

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
   azazel-tripwire.socket`. The gateway's own firewall must already accept
   TCP 2323 on `br0` input; Nexus does not open it. Status now shows
   "tripwire listening on 2323 (protected LAN)", and the audit chain has a
   `listening` record.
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
8. Negative check: from a host on the WAN side, connect to the gateway's WAN
   address on 2323. The connection is refused by the kernel and nothing is
   recorded.
9. Disable again (`systemctl disable --now azazel-tripwire.socket`). The
   audit chain has a `stopping` record.

What this demo shows is the loop and the boundary. It does not show that the
tripwire catches real intruders, and nobody should describe it that way.

## Risks

- **A new listening surface on the protected LAN.** Every LAN host,
  including a compromised one, can reach it. Accept-and-close with no read
  keeps the surface to the kernel's TCP stack and one `accept` loop, but it
  is still a surface the product did not have.
- **Flooding.** A host can open connections as fast as it likes.
  `MaxConnections`, the 10-second aggregation, the service's own budget and
  intake's opening budgets bound the cost; the evidence ledger sees counts,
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

## What would change on acceptance

**AGENTS.md, "Removed: do not rebuild".** The first bullet becomes:

> - Do not add decoy, deception, exposure-tier or redirect code, units,
>   accounts or documents, except the tripwire of
>   ADR-0023 (`docs/adr/0023-deception-small-reintroduction.md`): one
>   socket-activated, unprivileged service that accepts on up to three ports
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

**ADR-0015.** The Deception open question gets a pointer: "First answer:
ADR-0023 (tripwire, not driven by Edge redirects)."

**Code and documents touched by the implementation**, for the next worker:
`runtime/src/azazel_nexus_runtime/hardening.py` (profile, socket rendering,
`_check_tripwire_unit`, the listening comment), `tools/render_units.py`
output, a new `runtime/src/azazel_nexus_runtime/tripwired.py` and a parser
module under `src/azazel_nexus/`, the peer route in `edge_intaked.py`, the
incident origin, the explanation template, the status read model with its
goldens and vectors, `docs/runtime-boundary.md`, `docs/operator-ui.md` and
`docs/operations.md`.
