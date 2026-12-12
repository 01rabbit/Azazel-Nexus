# ADR-0032 · A delegated, scoped, short-lived signing key for console re-commissioning

Status: **accepted (2026-12-12), to be built after first light (#478).**
Design only; nothing in it is built. The owner's decisions are under
"Owner decisions"; where they narrow the proposal below, the decisions win.
Until it is built, ADR-0031 D1 (a) stays the only way to sign.

## Context

[ADR-0031](0031-console-recommissioning-signing.md) (accepted 2026-12-12)
keeps every operator signature off the node (D1, option (a)). A full
re-commissioning from the console therefore takes three round trips to the
operator's workstation (draft, proposal, activation request), and a renewal
takes one. Each round trip is: save the payload, move it to the workstation,
run `tools/operator_sign.py`, paste the signature back.

The owner gives the most weight to "no added steps" ([ADR-0028](0028-operator-console-operations.md)
D7) and asked, with the decision on ADR-0031, for its option (c1) to be
designed now as its own ADR: a key the node holds, which may sign only what
an operator delegated to it in advance, for this node only, for a short time.
This is that design. It is not a relaxation of ADR-0031; until it is
accepted and built, (a) is the only way.

What an off-node signature protects, and what this ADR would trade: with (a),
an attacker with root on the node cannot produce an approval that survives
the next activation pass, because the approving key is not on the node. With
(c1), inside the delegation's window and scope, it can. Outside them, it
cannot. The design below keeps the window and the scope as small as the
owner's "no added steps" allows, and makes every use visible.

How approvals are verified today (code that a delegation would change):

- `operator_trust.approval_message(purpose, payload)` is the transcript an
  operator signs: a fixed prefix, the purpose (`commissioning`,
  `commissioning-proposal`, `activation`, ...) and the payload bytes.
- `OperatorTrust.verify` checks an Ed25519 signature against the enrolled,
  unrevoked operator key named in the payload
  (`/etc/azazel/operator-trust/operators.json`, root, read fresh by each
  verifier).
- The verifiers are `commission-review` (the draft), `proposal-review` (the
  full proposal), `az-activation install` (the activation request) and, at
  every boot, the activation pass, which re-verifies the installed approval
  against the operator store and the high-water floors before it grants
  anything.

## Decision (proposed)

### D1 · A delegation is an operator approval of a node key

The operator signs, off the node and with the enrolled key, one new
approval purpose, `delegation`. Its payload names:

- `delegation_id` (random, 128 bits) and `operator` (the enrolled label);
- `node`: the node's commissioning evidence digest
  (`lite_trust_ops.production_evidence_digest`, the same value the activation
  pass derives), so the delegation is void on any other node and on this
  node after its commissioning changes, except as D3 allows;
- `node_key`: the Ed25519 public key the node generated for this delegation
  (D2);
- `purposes`: a subset of `activation`, `commissioning`,
  `commissioning-proposal` (owner question 1);
- `not_before`, `not_after`: a window no longer than the policy's cap
  (owner question 2), checked against the high-water time floor as well as
  the clock (D4);
- `max_uses`: per purpose, by default one;
- `bounds`: what each delegated approval may say, checked by the verifier
  against the delegated payload, not trusted from it:
  - activation: the units no wider than the activation policy, the lease no
    longer than the policy's cap, the approval sequence above the high-water
    floor (as today);
  - commissioning: the SHA-256 of the role set the operator confirmed in the
    console (the roles of the `net.confirm` record), so the node can sign a
    draft for exactly those roles and no others;
  - commissioning-proposal: the M.I.O. ceiling no higher than the previous
    proposal's;
- `security_epoch`: the current one; a raise voids every delegation.

### D2 · The node key is per delegation, never reused, never exported

- The re-commissioning helper (ADR-0031 D2, root) generates the key pair
  when the operator asks for a delegation, writes the private key into the
  encrypted commissioning directory (`/etc/azazel/commissioning/delegation/`,
  root `0700`, file `0600`), and returns only the public key and the
  delegation payload for the operator to sign.
- One key per delegation. When the delegation is used up, expires, is
  revoked or the run ends, the helper overwrites and deletes the private key
  (it is not evidence; the public key and every use stay in the ledgers).
- The private key never leaves the helper's process: no verb returns it, no
  file outside that directory holds it, `az-opsd` never reads it.
- Holding it in the TPM (ADR-0031 (c2)) would stop copying, not use by a
  compromised node; it is a later option (owner question 6), not part of this
  design.

### D3 · Verification accepts a delegated signature only through the chain

`OperatorTrust.verify` gains one path, used by the same verifiers as today:
an approval signed by a node key verifies only with a delegation that

1. verifies against the enrolled, unrevoked operator key it names, with the
   purpose `delegation`;
2. names this node's evidence digest (for `commissioning` and
   `commissioning-proposal`, the digest before the run; recorded in the
   delegation as `node`, and the run's new digest is the one the pass
   derives afterwards);
3. is inside its window by both the clock and the high-water time floor;
4. lists the approval's purpose, has uses left, and whose bounds hold for
   the approval's payload;
5. is not revoked (D5) and carries the current security epoch.

The approval itself names the delegation (`delegation_id`) and is recorded
with it. A verifier that cannot read the delegation refuses, as for any
other approval. The activation pass is one of these verifiers: an installed
approval signed under a delegation is re-verified at every boot against the
delegation's window and the use counter, so an expired delegation cannot keep
an approval alive beyond its own lease either.

### D4 · Use counting and time

- Uses are counted in the high-water store's directory
  (`/var/lib/azazel/state/activation/delegations.json`, root), raised before
  the signature is made and never lowered. A compromised root could reset
  it; counting hinders replay by a non-root fault and makes a reset visible
  against the ledger, it does not prevent a compromised root.
- Time: `not_after` is compared with the larger of the clock and the
  high-water time floor. A node whose clock is set back cannot widen the
  window past the floor; it can still use the window until the floor passes
  `not_after`.

### D5 · Revocation and visibility

- A delegation ends at `not_after`, at `max_uses`, at a security epoch
  raise, or by the operator's revocation (a `delegation_id` added to the
  operator store's revocations, signed like any other operator change).
- Every use is recorded in the operations ledger (D5 of ADR-0028) and in
  the verifier's own ledger with the delegation id, the purpose, the payload
  SHA-256 and the node key's fingerprint.
- `azazel-nexus status` and the console show, while a delegation is live,
  that it exists, its purposes, uses left and expiry, and after it was used,
  that the approval in force was signed by the node under delegation N from
  operator O, not by the operator. A person reading status can tell a
  delegated approval from an operator's.

### D6 · The console flow

- Standing delegation (owner question 3, option S): at handover or at any
  calm moment, the console's re-commissioning card offers 「委任を作る」. The
  helper makes the key and the payload; the operator signs it once on the
  workstation and pastes the signature. Later runs within the window need no
  round trip for the delegated purposes.
- Per-run delegation (option R): the first press of a run asks for the
  delegation; the run then signs its later stages itself. A full run goes
  from three round trips to one; a renewal stays at one.
- A stage whose purpose is not delegated, or whose payload falls outside the
  bounds, falls back to (a) for that stage: download, sign, paste.

## Zero-trust check

| Baseline | (a) today | (c1) as designed |
| --- | --- | --- |
| Cryptographic identity of the approver | the operator's enrolled key | the operator's key for the delegation; a per-delegation node key for each use, named in the approval |
| No static long-lived key | yes | short-lived, per delegation, deleted after use or expiry |
| Isolation per identity | yes | per node (evidence digest) and per delegation |
| Deny by default, least agency | yes | purposes and bounds listed in the delegation; anything else falls back to (a) |
| Every step recorded | ops ledger and CLI ledgers | same, plus each delegated use with the delegation id |
| Automate only bookkeeping; decisions to humans | the person signs each approval | the person decides the scope in advance; the node applies it |
| Prevents or only hinders self-approval after compromise | prevents | **hinders**: within window and scope a compromised node can approve itself; outside them it cannot |

What a compromised node could do with a live delegation, and nothing more:
approve, within the bounds, the purposes listed, as many times as the counter
allows (or more, if it resets the counter), until the window ends by the
time floor. With activation only and one use, that is one activation
approval no wider than the policy allows, valid at most for the policy's
lease cap; with commissioning delegated too, one commissioning of the roles
the operator confirmed. It cannot widen the units, the lease or the roles,
act on another node, or act after the window and the time floor.

Friction versus prevention (the owner's checklist): the window, the use
count and the bounds are friction against a compromised root; the operator
key staying off the node and the per-node digest are prevention against
using a delegation elsewhere. The honest statement is that (c1) turns
"prevents self-approval" into "limits self-approval to what was delegated".

## Cost and order

- New approval purpose and payload decoder (`operator_trust`), the chain in
  `OperatorTrust.verify`, the use counter beside the high-water store, the
  revocation list in the operator store, and the delegation path in each of
  the four verifiers, including the activation pass.
- The activation pass's input path is first-light critical. Changing it
  before first light (#478) widens the first-light surface; the owner
  decides the order (owner question 5). A first slice that delegates only
  `activation` touches the pass and `install`, not the commissioning
  verifiers.
- Tests: chain refusals (wrong node, expired by clock or floor, used up,
  revoked, epoch raised, bounds exceeded, purpose not listed), the fallback
  to (a), the deletion of the key, and the status display.
- Measurement on the pilot: none of this is verified until it runs there.

## Alternatives considered

- **(a) only** (ADR-0031 D1): the baseline; kept as the fallback for every
  stage a delegation does not cover.
- **(b) the owner's key on the node**: refused in ADR-0031; a node
  compromise would approve for every node that enrolls the key.
- **A standing node key with no delegation document**: a static key with
  node-wide authority; fails "no static long-lived key".
- **(c2) TPM-held key**: a holder for the (c1) key, not a substitute (D2).
- **(c3) hardware key at the node**: a compromised node can show one payload
  and ask for a touch on another; not adopted.

## Owner questions

1. Purposes: delegate `activation` only (renewals need no round trip, a full
   run needs two), or also `commissioning` and `commissioning-proposal` (a
   full run needs one, or none with a standing delegation)?
2. Window: the longest a delegation may be valid (proposal: 24 hours for a
   standing delegation, 2 hours for a per-run one), and is a use count of one
   per purpose right?
3. Standing (S) or per-run (R) delegation, or both with S limited to
   `activation`?
4. Visibility: is the status and console display in D5 enough, or should a
   delegated use also need the operator to acknowledge it afterwards (an
   extra step, but no signature)?
5. Order: build this after first light (#478), or the `activation`-only
   slice before it?
6. Later: hold the node key in the TPM once the pilot's TPM use is designed?

## Owner decisions (2026-12-12)

The owner accepted the recommendation on each question.

1. **Purposes: `activation` only.** `commissioning` and
   `commissioning-proposal` stay signed off the node with the enrolled key
   (ADR-0031 D1 (a)). A renewal needs no round trip; a full run needs two.
2. **Window and uses:** at most 2 hours for a per-run delegation and 24 hours
   for a standing one; each may be used once per purpose.
3. **Both kinds**, the standing (S) delegation limited to `activation`.
   (With decision 1 both kinds carry `activation` only.)
4. **Visibility: display and record only.** Every delegated use is shown in
   status and the console (D5) and recorded in the ops ledger; no
   acknowledgement step after a use.
5. **Order: after first light.** First light uses ADR-0031 D1 (a) only; this
   ADR does not widen it, and no slice is built before #478 closes.
6. **TPM:** hold the node key in the TPM, after the pilot's TPM use is
   designed. The 2026-12-12 incident (a Secure Boot database update changed
   PCR 7 and the commissioning volume did not unlock; see
   [operations](../operations.md#firmware-and-secure-boot-updates-on-a-tpm-bound-node))
   is an input to that design.

What this trades, restated for the decided scope: inside a delegation's
window, an attacker with root on the node can produce one activation
approval for this node; it cannot produce a commissioning or a proposal, and
outside the window it cannot produce anything.
