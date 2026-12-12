# ADR-0028 · Operations in the operator console

Status: **proposed (2026-12-12).** Not accepted; nothing here is implemented.
It answers the owner's direction of 2026-12-12: the operator console (8443)
follows the field console prototype (8450), and is no longer read-only.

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

## Decision (proposed)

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
`azazel-nexus ui-login`, `azazel-operator` group) and CSRF token stay. An
operation that changes the node also needs a second one-time code issued for
that operation (step-up), valid for 60 seconds. The session alone never
changes the node.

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
- d. Per-user bandwidth. **Not implemented until the owner amends the
  authority rule (Q2).** Without the amendment it is rejected by
  CONTRIBUTING.md as written.

## Questions for the owner

- Q1. Privilege model: capabilities and polkit as in D3 (recommended), or a
  second root unit?
- Q2. Per-user bandwidth enforces a policy on traffic. Choose one:
  (a) amend the rule so that Nexus may apply operator-set bandwidth limits
  that make no security decision, while Edge stays the only security
  decision and enforcement authority; (b) move bandwidth shaping to Edge, so
  that Nexus only sends Edge the operator's settings; (c) leave it out of the
  product.
- Q3. M.I.O. settings wait for ADR-0022 (#538). Accept that order?
- Q4. Step-up code (D4) for every node-changing operation, or only for
  network roles and re-commissioning?

## Consequences

- AGENTS.md, CONTRIBUTING.md (if Q2 (a)), ADR-0019 and ADR-0021 are amended
  in the same PR that accepts this ADR.
- `hardening.py` gains the `az-opsd` profile and a check that pins it; the
  units are rendered by `tools/render_units.py`.
- New attack surface: a local socket that changes the node. It is reachable
  only from `az-ui`, which itself accepts only loopback connections with a
  logged-in session; a stolen session cannot change the node without the
  step-up code.
- The field console prototype stays a prototype (PR #540, not merged). It is
  retired from the pilot when the product covers its operations.

## Zero-trust check (owner's standing practice)

| Control | Met by | Gap |
| --- | --- | --- |
| Cryptographic identity | — | the operator is identified by a one-time code and group membership, not a key |
| No static key; short-lived tokens | one-time codes, 60 s | — |
| Isolation per identity | `az-ui` and `az-opsd` separate accounts | — |
| Deny by default, least agency | fixed verbs, fixed unit list, capabilities | per-user bandwidth (Q2) |
| Every operation recorded | D5 | — |
| Automatic first triage of alerts | out of scope | — |
