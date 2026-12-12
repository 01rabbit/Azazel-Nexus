# ADR-0031 · Signing and privilege for re-commissioning from the operator console

Status: **accepted (2026-12-12).** The owner answered every question as
recommended; the decisions are in "Decisions" below. It decides how ADR-0028
D6 b (re-commissioning from the operator console) signs and which privileged
step it may start. The parts that are the same under every option were built
first (#576); the helper, the polkit rules and the reboot followed
(see "What is built").

## Context

[ADR-0028](0028-operator-console-operations.md) brings re-commissioning into
the operator console: one press per stage and at most one confirmation (D7),
a login made in the last 15 minutes (D4), every step recorded (D5), no root
in `az-opsd` (D3), and a new `ROOT_UNITS` entry named for the owner if a step
cannot work without root.

Re-commissioning, as the product does it today
([commissioning](../commissioning.md), [operations](../operations.md#observe-baseline-activation-tooling-206-p3)),
is a root ceremony with three operator signatures made off the node:

| Step | Command (root unless noted) | Signed off-host (`tools/operator_sign.py`) |
| --- | --- | --- |
| commissioning draft | `az-nexus-commission commission --gateway` (interactive terminal required) | purpose `commissioning` |
| full proposal | `commission-review`, then `proposal-export` | purpose `commissioning-proposal` |
| activation | `proposal-review`, `az-activation generation-publish`, `az-activation request` | purpose `activation` |
| install | `az-activation install --replace` | — |
| reboots | the activation pass runs once per boot | — |
| Knowledge Lite trust | `az-nexus-commission trust-enroll` under the new commissioning digest | — (typed confirmation) |

Each later payload depends on the earlier signature: `proposal-export` reads
the reviewed draft, and `generation-publish` binds the verified proposal. So
the three signatures are made in order, not at once.

The field console prototype (`tools/field_console/recommission.py` on
`proto/field-console-netroles`, PR #540) does all of it with one button. It
runs as root, drives each interactive command through a pseudo-terminal by
matching prompts, and **signs with the owner's seed kept on the node**
(`/etc/azazel/field-console/owner.seed`, root `0600`). The owner chose that on
2026-12-10 for the prototype only and wrote that main needs an ADR. The
prototype's own document states the cost: a compromised node can approve
itself.

What an off-host signature protects: the node's own code collects the
context and verifies the approval, but whether this commissioning and this
activation are approved at all is decided by a key the node does not hold.
An attacker with root on the node can then do anything root can do until the
next boot, but cannot produce a new approval that survives the next
activation pass. With the key on the node that boundary is gone, and if the
key is the owner's own key (as in the prototype) it is gone for every node
that enrolls that key, not only this one.

## Options

### (a) Off-host signing kept

The console does everything but sign. Per signature stage it shows what is
about to be approved (in plain Japanese: the roles, the units, the validity
window), the payload's SHA-256 (as text and as a QR code), and offers the
payload as a download. The operator signs it on their workstation with
`tools/operator_sign.py` (or a hardware-key signer that produces the same
Ed25519 signature over `operator_trust.approval_message`) and pastes the
signature back into the same card. The console passes it to the product's
own verifier (the commissioning and activation CLIs) and continues.

- Security: unchanged from today. The node never holds a signing key.
- D7: three round trips to the workstation for a full re-commissioning, one
  for renewing the activation only. Each is "download, sign, paste", which
  is an extra step for the operator compared to the prototype, though not a
  step added to the product: it is today's procedure, made shorter.
- Needs: a workstation (or phone) with the key, at the node or reachable;
  the payload leaves the node (the draft and proposal carry raw interface
  identity, as they do today when copied to the workstation).

### (b) The owner's or a site signing key on the node (the prototype)

- D7: zero round trips; one button.
- Exposure: node compromise ⇒ self-approval. A long-lived static key on the
  node, readable by root, is exactly what the owner's zero-trust baseline
  rules out ("no static long-lived keys"). If it is the owner's key, a
  compromise of one node yields approvals that every node enrolling that key
  accepts. The record shows that the node approved itself, not that a person
  did.
- Also lost: the separation between who proposes (the node) and who approves
  (the operator), which ADR-0028 D8 and CONTRIBUTING lean on for every other
  approval.

### (c1) A delegated, scoped, short-lived node key

The node generates its own key; the operator signs, off-host and once, a
delegation: this node's key may sign `activation` (and, if the owner wants,
`commissioning` and `commissioning-proposal`) for this node digest only,
until a short expiry (hours, not days), at most N times, and, for
commissioning, only for the roles the operator confirmed. The verifiers
accept a signature by the node key only with a valid delegation.

- Exposure: within the window and the scope, a compromised node can still
  approve itself; outside it, it cannot. Revocation is the expiry.
- D7: one off-host signature per re-commissioning instead of three, made
  before the stressful moment (for example at handover).
- Cost: a new approval format and changes to the activation and
  commissioning verifiers (the activation controller's input path), which
  the in-flight controller fix and first light both touch. Large.

### (c2) A TPM-bound node key

A key sealed to the node's TPM (and possibly to measured boot) cannot be
copied off. It does not stop a compromised running node from asking the TPM
to sign, so it does not stop self-approval; it only stops theft of the key.
The pilot's TPM use is not designed or measured. Not a substitute for (a) or
(c1); at most a way to hold the (c1) key.

### (c3) A hardware key held by the operator

A FIDO2/PIV/OpenPGP token that signs Ed25519 with a touch. If it is plugged
into the workstation this is (a) with less handling of a seed file. If it is
plugged into the node, a compromised node can show one payload and ask the
token to sign another; the touch proves presence, not what was approved.
WebAuthn from the console's browser signs a different message
(authenticator data and client data), which the verifiers do not accept.

### (c4) A phone signer by QR

The console shows each payload as QR codes and the phone (holding the key)
returns the signature as a QR code the console reads. Same security as (a).
Payloads of several kilobytes need several codes, and reading a code back
needs a camera on the node's console. Not available now.

## Privilege: who runs the root steps

Every step but the reboots and the final reading needs root today
(`commission_cli`, `activation_cli`, `lite_trust_ops` refuse non-root), and
`commission` also refuses a non-interactive terminal by design. `az-opsd`
runs as `azops` with `CAP_NET_ADMIN` only (ADR-0028 D3) and must not be
widened. AGENTS.md allows no unit to run as root beyond the activation
controller (`ROOT_UNITS`).

- (P1) **A fixed root oneshot per step**, `azazel-recommission@<step>.service`
  with `<step>` from a fixed list, started by `az-opsd` through systemd's
  D-Bus with a polkit rule that allows `azops` exactly `StartUnit` of those
  instances (as `RestartUnit` is allowed today). Its argv is fixed; its only
  input is a file in `az-opsd`'s state directory holding the operator's
  confirmed roles and the uploaded signature, which it reads, checks and
  passes to the product's own CLI verifiers; payloads with raw identity stay
  in the encrypted commissioning directory and the helper returns only their
  digests and, on request, their bytes. It needs a non-interactive input
  path in `commission_cli` (the operator's confirmed roles instead of typed
  answers) and is a new `ROOT_UNITS` entry. It conflicted with AGENTS.md as
  written then; the owner accepted it (D2) and AGENTS.md now names it.
- (P2) The operator runs one root command at the node per stage (`sudo
  az-nexus-recommission <stage>`), and the console shows progress. No new
  root unit; fails D7 (a terminal and a password under stress).
- (P3) Give the commissioning service (`commissiond`) the steps. It is not
  root either; it does not remove the need.

Reboots: the console needs to reboot the node twice. A polkit rule allowing
`azops` `org.freedesktop.login1.reboot` would be one press; AGENTS.md says no
unit or verb stops a unit, and a reboot stops every unit. Before the owner
decided (D3), the console asked the operator to restart the machine and
continued from the next boot by itself; it still does on a node without the
helper. The activation controller runs **one pass per
boot**; the console never starts a pass and never relies on a second one in
the same boot.

[Commissioning §10](../commissioning.md#10-closing-and-re-entering-commissioning)
requires, for re-entry, a physical local action, strong administrator
authentication, an explicit maintenance state and explicit handling of every
active lease. The console gives: loopback only (at the node or through an
SSH tunnel; not a physical action by itself), a login code plus D4's fresh
login (not strong authentication in the sense of a key), the run itself as
the maintenance state, and the activation approval replaced by `install
--replace`. Whether that meets §10 is an owner question.

## Zero-trust check

| Baseline | (a) off-host | (b) key on node | (c1) delegated |
| --- | --- | --- | --- |
| Cryptographic identity of the approver | yes, the operator's enrolled key | the node's root, not a person | the operator's key for the delegation; the node for each use |
| No static long-lived key | yes | **no** | short-lived, scoped |
| Isolation per identity | yes | **no** (one key, every node) | per node |
| Deny by default, least agency | yes | the node approves anything | within scope |
| Every step recorded | ops ledger + CLI ledgers | same | same |
| Automate only bookkeeping; decisions to humans | yes: the person signs | **no**: the node decides | partly: the person delegates in advance |
| Prevents or only hinders self-approval after compromise | prevents | neither | hinders (window, scope) |

## Recommendation

Adopt **(a)** for the product now, and do not bring (b) into main. Make (a)
as short as it can be: one card, prepared payloads, a plain summary and a
digest with a QR code beside each, the payload as one download, one paste
field, the CLI's verdict in one sentence, and progress that survives the
reboots. If field use shows that three round trips fail D7, write (c1) as its
own ADR with the verifier changes, rather than relaxing (a).

For privilege, (P1) is the only option that meets D7, and it needs the owner
to accept a second root unit (with its fixed step list, fixed argv and polkit
start-only rule) and a non-interactive commissioning input. Until then the
console prepares, records and resumes but cannot start a root step; it says
so in one sentence.

## Decisions (owner, 2026-12-12)

- **D1 (Q1) Signing: (a), off the node.** The node holds no signing key.
  Every signature is made on the operator's workstation and pasted into the
  console. (b) does not come to main. Because the owner gives "no added
  steps" (ADR-0028 D7) the highest weight, (c1) is designed now, as its own
  ADR (ADR-0032, `docs/adr/0032-delegated-signing-key.md`, proposed in its
  own pull request); nothing of it is built before that ADR is accepted.
- **D2 (Q2) Root steps: (P1).** `azazel-recommission@.service` is the second
  entry of `ROOT_UNITS` and the last: a oneshot template whose one argument
  is the instance name (`%i`), checked against a fixed list of steps
  (`draft`, `proposal`, `activation`, `install`, `knowledge`, `abandon`);
  one fixed program, no shell, no other program, no `[Install]` section.
  `azops` may start exactly those instances through systemd's D-Bus, by a
  polkit rule, and nothing else. `az-nexus-commission commission` gains one
  non-interactive input, `--console-roles`, which reads the roles the
  operator confirmed in the console from a fixed root-owned file in the
  encrypted commissioning directory. AGENTS.md names the exception.
- **D3 (Q3) Reboots: `azops` may reboot through login1.** A polkit rule
  allows `azops` `org.freedesktop.login1.reboot` and
  `org.freedesktop.login1.reboot-multiple-sessions`, and nothing else of
  login1 (not `reboot-ignore-inhibit`, not power-off). It is an explicit
  exception to "no verb stops a unit", named in AGENTS.md. The console asks
  for the reboot only after the stage's result is in the ledger and only
  after this boot's activation pass has run; the activation controller still
  runs one pass per boot and nothing here starts it.
- **D4 (Q4) Commissioning §10 re-entry.** For re-commissioning from the
  console, these together are the re-entry condition: the local console
  (loopback only), the login code, a login made in the last 15 minutes
  (ADR-0028 D4), and the run state as the maintenance state. The active
  activation lease is handled by replacing the approval (`install
  --replace`) and the two reboots.
- **D5 (Q5) Operator label.** The commissioning draft, the reviews and the
  activation request are made in the name of the enrolled operator: the one
  unrevoked key in the operator trust store (today `owner`). With none or
  more than one, the helper refuses the step and changes nothing.
- **D6 (Q6) Payload delivery.** The draft and the proposal (raw interface
  identity) and the activation request may leave the node as file downloads
  through the console. They are never displayed; the console shows the
  purpose, the SHA-256 and the size.
- **D7 (Q7) The prototype's seed.** Once the product can re-commission, the
  prototype node's on-node owner seed is removed from the pilot. The
  coordinator does that on the pilot by hand; the procedure is in
  [operations](../operations.md#console-re-commissioning-adr-0028-d6-b-adr-0031).

## What is built

### First (#576, same under every option)

- `az-opsd` verbs, all through the ops ledger (D5): the re-commissioning
  state and what the console changed since the last re-commissioning it
  recorded (confirmed network roles); start and next stage (fresh login, D4);
  the payload of the stage waiting for a signature with its SHA-256;
  acceptance of a pasted detached signature, bound to the SHA-256 the
  operator saw; cancel; and resumption after each reboot from this boot's
  activation pass summary (`/run/azazel-activation/last-pass`, readable by
  `azops`), recorded with no session.
- A helper seam, absent at first: every step that needs root answered
  `recommission_helper_absent` and changed nothing.
- A re-commissioning card on NOC beneath the network roles card.

### Then (after the decisions)

- The helper program `az-recommission-step` (`recommission_helper`) and its
  unit, pinned whole in `hardening.ServiceProfile`: root, `AF_UNIX
  AF_NETLINK`, `CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER
  CAP_SETGID CAP_SETUID` and nothing else, writable `/etc/azazel`,
  `/var/lib/azazel` and its own tmpfs leaf `/run/azazel-recommission`
  (`root:azops 2750`); not the systemd tree, the bootstrap overlay, the
  once-claim or the grant markers. It reads one request that `az-opsd` wrote
  in its own state leaf (`azops`, `0600`, a fixed shape: roles from a fixed
  vocabulary, a SHA-256, a 64-byte signature as hex, no path, no command),
  runs that one step with the product's own code in process, and writes one
  result (and a payload copy for download) into its leaf. The operator's
  press and confirmation in the console stand for the typed confirmation
  words of the terminal procedure (`PUBLISH`, `REPLACE`, the trust
  enrollment word, `EXPORT`); every verifier is the one the terminal
  procedure uses, and no signature check is skipped.
- `draft` moves the previous commissioning inputs aside into
  `/etc/azazel/commissioning/archive-RUN/previous/` (inside the encrypted
  directory; nothing deleted), because the product refuses to propose over
  retained proposal state. `abandon` (cancel before install) puts them back
  and keeps what the run made in `archive-RUN/abandoned-N/`. `knowledge`
  moves the previous Knowledge Lite trust root aside into
  `/var/lib/azazel/lite-trust.previous-RUN/` and enrolls the previous request
  under the new commissioning digest.
- `az-opsd` starts the helper (`StartUnit` of a fixed instance and nothing
  else) and reads its answer from `tick`, because a step can take longer than
  one console request waits. It asks login1 for each reboot from `tick`
  after the stage is recorded. A node without the helper program keeps
  answering `recommission_helper_absent`.
- Two polkit rules: `49-azazel-recommission.rules` (start of the helper's
  instances, login1 reboot) before `50-azazel-opsd.rules` (restart of a
  fixed list), which refuses `azops` every other unit operation.

## Owner questions (answered 2026-12-12, see "Decisions")

1. Signing: (a) off-host for the product, as recommended? Or (c1) designed
   now? (b) is not recommended for main.
2. Root steps: accept (P1), a second `ROOT_UNITS` entry
   (`azazel-recommission@.service`, fixed steps, started only by `azops`
   through polkit), and a non-interactive input to `az-nexus-commission
   commission` that reads the operator's confirmed roles? Or (P2)?
3. Reboots: may `azops` reboot the node through polkit
   (`org.freedesktop.login1.reboot`), as an exception to "no verb stops a
   unit"? Otherwise the console asks the operator to restart the machine.
4. Commissioning §10 re-entry: does the console's loopback access, login
   code with fresh login and the run's maintenance state meet it, or is a
   physical action at the node (a button, a key) required as well?
5. The operator label written into the commissioning record and the
   activation request: the enrolled operator whose key signs (asked once per
   run), or a fixed label per site?
6. Payload delivery: may the draft and proposal (raw interface identity)
   leave the node through the console's download, as they leave today by
   copy to the workstation?
7. The prototype: keep its on-node seed only on the pilot until the product
   covers re-commissioning, then remove the seed from the pilot?
