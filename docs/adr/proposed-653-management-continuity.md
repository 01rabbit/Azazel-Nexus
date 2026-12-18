# Proposed decision for #653 — preserve a verified management route

Status: proposed. Supplements ADR-0029 and ADR-0028. No authority or deployment change.
Depends on 01rabbit/Azazel-Edge#675. No new listener or privileged UI action.

## M1 — invariants

Pre-authentication traffic cannot prove operator identity. Neither DHCP history nor a
source IP authenticates an operator. Require signed plane separation, a protected ingress
role, a verified independent management path and a local recovery console. Revalidate
after role, address, boot or generation changes. A multiplexed session is not a new path.
No new conflicting lease or renewal on unknown input. Preserve existing sessions.
Do not enable the policy on a node without independent containment.

Edge owns live decisions, exact rule identity, lease clocks, suppression and rollback.
Nexus reports separation, counts and uncertainty. M.I.O. cannot approve actions.
Loss of listeners invalidates evidence. A present socket cannot establish isolation.
The candidate adds withdrawal-only sampling between full checks. It cannot close the
sampling race, detect socket substitution, guarantee scheduling or survive publisher
failure. Require current target proof at Edge commit and renewal, generation fencing,
and bounded independent expiry. Keep WAN access to the origin denied independently
of redirect lifetime. A failed precondition must never install a bypass. Before release
verify containment. On uncertainty escalate locally, never flush tables or delete by handle.
Audit intent, owner, boot, lease generation, monotonic deadline and outcome. Reconcile
on restart. Unknown ownership blocks mutation. Verify absence AND continued containment.

## M2 — acceptance

Use [the recovery checklist](../management-continuity.md). A protected AP is not a
verified management route until all same-client checks pass. See #644, #645 and #652.

## M3 — proposed signed maintenance and telemetry

A protected local operator approves a single resource, scope, generation and bounded
monotonic expiry. Require fresh challenge, audit availability, no replay, no wildcard,
and a separate application approval. Edge suppresses only that lease's reapplication
until expiry, rechecks policy at expiry and records reconciliation. No global disable.
Use independent redacted snapshots with generation, freshness, pseudonymous scope,
action, reason/event reference, start, expiry, release condition, outcome and observed
postcondition. Missing samples stay unknown. An individual release control requires
separate review of authorization, transport and containment. Do not infer remaining
time from contact records. The UI currently exposes counts only and explicit gaps.
