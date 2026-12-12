# ADR-0028 · Operations in the operator console

Status: **accepted (2026-12-12), owner decision.** Nothing here is
implemented; implementation is separate PRs. It answers the owner's direction
of 2026-12-12: the operator console (8443) follows the field console
prototype (8450), and is no longer read-only. The owner's answers are under
"Owner decisions" below.

## Context

The operator console is read-only by decision: ADR-0019 ("the absence of any
action") and ADR-0021 (unchanged from ADR-0019). Its unit is pinned to that
shape in `hardening.py` (`_check_ui_unit`): account `azui`, no supplementary
group, no capability, `AF_UNIX` only, `PrivateNetwork=yes`, and the only
writable path is the login-code leaf.

The field console prototype (`tools/field_console`, PR #540) has been run on
the pilot machine and shown to the owner's management. It runs as root with no
login. Besides its screens, it performs these operations:

| Operation | What it changes on the node |
| --- | --- |
| Network role assignment (`/api/net/plan`, `apply`, `confirm`, `rollback`) | interface roles, addresses, nftables; reverts unless confirmed |
| Re-commissioning (`/api/recommission/start`) | reruns the commissioning procedure |
| Service restart (`/api/service/restart`) | restarts a listed unit |
| Joining the access point (`/api/ap/join`) | shows the Wi-Fi passphrase and a joining QR code |
| M.I.O. settings (`/api/mio-route`, `/api/mio-trial`) | chooses and tries a local model (Ollama) |
| Per-user bandwidth (`/api/users`) | marks forwarded traffic per user role with nftables and shapes it with tc |

On 2026-12-12 the owner chose to bring all six into the product, the display
first (a separate PR) and the operations after this ADR.

Each operation meets a rule that is in force now:

| Rule (where) | Operations it stops |
| --- | --- |
| The console has no action (ADR-0019, ADR-0021) | all |
| The UI unit has no capability, no group, no network (`hardening.py` `_check_ui_unit`) | all, if the UI performs them itself |
| Only the activation controller runs as root (AGENTS.md, `ROOT_UNITS`) | all, as the prototype does them |
| No unit or verb stops a unit; the controller stops nothing (AGENTS.md, ADR-0013) | service restart |
| No model fetcher, host, AI route or slow lane (AGENTS.md, ADR-0016) | M.I.O. settings; ADR-0022 (#538) proposes the return and is not accepted |
| Edge's arbiter is the only decision and enforcement authority; a change that moves any into Nexus is rejected regardless of merit (CONTRIBUTING.md, AGENTS.md) | per-user bandwidth, which enforces a policy on forwarded traffic |

## Decision

D1. **The console may perform the operations listed in D6, and no other.**
ADR-0019's and ADR-0021's "absence of any action" is superseded for those
operations only. The read-only badge is removed. Every screen still shows
that Edge decides and enforces security.

D2. **The UI process stays unprivileged.** `az-ui` keeps its profile. It
passes an operation request to a new operations service, `az-opsd`, over one
local socket that only `az-ui` may open. `az-opsd` holds the narrowest
privilege each verb needs (D3), runs a fixed program per verb with validated
arguments, and runs no shell and no free-form command.

D3. **Privilege per verb, not root.** `az-opsd` runs as its own account with
`CAP_NET_ADMIN` for network roles and bandwidth. It restarts units through
systemd's D-Bus with a polkit rule limited to a fixed list of Azazel units.
Re-commissioning starts the existing commissioning path; it does not
reimplement it. If a verb cannot work without root, it is named in the
implementation PR as a new `ROOT_UNITS` entry for the owner to accept, and is
not added quietly.

D4. **Who may operate.** The existing login (a one-time code from
`azazel-nexus ui-login`, `azazel-operator` group) and CSRF token stay.
Network role assignment and re-commissioning also need a fresh login: one
made in the last 15 minutes. An operator who has just logged in does
nothing more; only an older session asks for a new code, on the same screen,
before the operation. The other operations need the session only.

D5. **Every operation is recorded.** `az-opsd` appends a hash-chained record
before it acts (request, operator session, verb, arguments, plan) and after
(result, exit status, rollback). The console shows the records. A failed
append refuses the operation.

D6. **The operations.**

- a. Network role assignment, with plan, apply, confirm, and automatic
  rollback when not confirmed in time, as the prototype does.
- b. Re-commissioning, service restart from a fixed list, and showing the
  access point's joining details. The restart list is fixed in code.
- c. M.I.O. settings. **Not implemented until ADR-0022 is accepted.** This
  ADR does not lift ADR-0016.
- d. Per-user bandwidth, under the amended authority rule (D8).

D7. **An operator who is not a specialist must be able to use every
operation under stress, without extra steps.** Each operation is one press
on the screen where its need is shown, plus at most one confirmation that
says in plain Japanese what will change and how it is undone. Safety comes
from automatic rollback and the record (D5), not from added steps: no typed
confirmation word, no second screen, no code beyond D4. A refusal says what
to do next in one sentence.

D8. **Amended authority rule.** Edge's deterministic arbiter remains the only
security decision and enforcement authority. Nexus may apply bandwidth
limits that an operator set for a user role; such a limit makes no security
decision, is never set or changed by Nexus itself, is never derived from an
alert, and never stands in for Edge when Edge is degraded or absent.
CONTRIBUTING.md and AGENTS.md carry this text.

## Owner decisions (2026-12-12)

- Q1. Privilege model: capabilities and polkit, as in D3.
- Q2. Per-user bandwidth: amend the rule so that Nexus may apply
  operator-set bandwidth limits that make no security decision (D8).
- Q3. M.I.O. settings wait for ADR-0022 (#538).
- Q4. Extra authentication only for network roles and re-commissioning. The
  owner added: every operation must be easy for an operator who is not a
  specialist, under stress, without added steps (D7). D4 therefore asks for
  nothing more than a login made in the last 15 minutes.

### Implementation decisions (2026-12-12, PR #566, network roles)

- The network roles write only Nexus-owned nftables tables
  (`inet azazel_nexus_roles`, `ip azazel_nexus_roles_nat`) and never Edge's
  tables, including the ones Edge's Debian gateway procedure installs. Where
  those Edge tables forward only to another uplink, Nexus's tables cannot
  widen that, and the plan says so.
- Writing `/etc`, NetworkManager, DHCP for a new uplink, moving the access
  point to another radio and restarting the gateway units are left out;
  persistence waits for a separate ADR. A confirmed assignment lasts until
  the next boot, and the console says so.
- The automatic revert of an unconfirmed apply proceeds even when its first
  ledger record cannot be written: the one exception to D5's refusal on a
  failed append.

### Implementation decisions (2026-12-12, PR #577, bandwidth)

Proposed in the implementation PR and accepted by the owner on 2026-12-12
(Q1–Q6 below the list).

- The limits are applied on the protected LAN's bridge `br0` only: download
  by an htb root on its egress, upload by policing on its ingress. The
  upstream's egress, whose root qdisc the decoy owns (ADR-0029), is never
  named, so no shared qdisc contract with the decoy is needed. Neither
  component takes over or deletes a qdisc it did not make.
- A ceiling applies to each device of the role (the prototype shared one
  download class per role). Upload over the ceiling is dropped (policed),
  not queued.
- A device is identified by a keyed HMAC of its hardware address; Nexus
  stores, shows and records no hardware address. Until an operator saves a
  setting nothing is applied; a device nobody registered is in the role
  利用者 (`user`) unless the operator chooses another role or none.
- Re-application when leases move runs inside `az-opsd` between requests
  (every 30 s). `azazel-opsd.socket` wants `azazel-opsd.service`, so once
  the socket is enabled `az-opsd` starts at boot and the saved limits apply
  without a console request; no new unit, account or capability, and no
  dependence on the activation pass.
- No automatic rollback: the node's own traffic to the LAN is never limited,
  so a limit cannot cut the operator off; undo is choosing the earlier value
  again or pausing every limit.

Owner decisions on PR #577 (2026-12-12): Q1 ceilings per device, accepted.
Q2 upload by policing, accepted. Q3 the limits must apply at boot without
waiting for a console request (implemented as above). Q4 a device nobody
registered defaults to 利用者 (`user`), not unlimited. Q5 the five fixed
roles, accepted. Q6 the field console prototype's shaping on the pilot's
`br0` is stopped at deployment (no code).

### Implementation decisions (2026-12-12, M.I.O. settings, D6 c)

D6 c is unblocked: ADR-0030 (accepted 2026-12-12) superseded ADR-0022 and
brought M.I.O. advice into the product. The implementation PR follows the
field console prototype's M.I.O. tab as its own screen.

- The root-owned pin file (ADR-0030 D4) stays the allowlist and the digest
  authority, and `az-opsd` stays `azops`. The operator's choice (route
  `local` or `none`, and the order of the pinned models) is a separate file
  `az-opsd` writes in a setgid `azops:azmioadvice` directory; the advice unit
  intersects it with the pins and refuses it whole when it is not
  `azops`-owned and private, a link, malformed, or names a model the pins do
  not. The settings can never add a model, a digest or the external route.
- The prototype's 「反映した設定で試す」 (a trial run on the demo incident) is
  not carried over: it needs a way to start advice outside the governed unit.

オーナーの決定（2026-12-12, PR #580）:

- Q1. `mio.settings.set` needs the logged-in session only, not a fresh
  login, as D4: advice cannot reach enforcement, and the settings only
  narrow the pins.
- Q2. No 「反映した設定で試す」 button now; a trial is designed anew with the
  model host in ADR-0030 slice 3.
- Q3. A settings file naming a model outside the pins stays refused whole
  (no model), never partly used.

## Consequences

- AGENTS.md, CONTRIBUTING.md, ADR-0019 and ADR-0021 are amended in the same
  PR that accepts this ADR.
- `hardening.py` gains the `az-opsd` profile and a check that pins it; the
  units are rendered by `tools/render_units.py`.
- New attack surface: a local socket that changes the node. It is reachable
  only from `az-ui`, which itself accepts only loopback connections with a
  logged-in session. A session older than 15 minutes cannot change the
  network roles or re-commission without a new code.
- The field console prototype stays a prototype (PR #540, not merged). It is
  retired from the pilot when the product covers its operations.

## Zero-trust check (owner's standing practice)

| Control | Met by | Gap |
| --- | --- | --- |
| Cryptographic identity | — | the operator is identified by a one-time code and group membership, not a key |
| No static key; short-lived tokens | one-time codes, 60 s | — |
| Isolation per identity | `az-ui` and `az-opsd` separate accounts | — |
| Deny by default, least agency | fixed verbs, fixed unit list, capabilities | per-user bandwidth is enforcement by Nexus, accepted by the owner (D8) |
| Every operation recorded | D5 | — |
| Automatic first triage of alerts | out of scope | — |
