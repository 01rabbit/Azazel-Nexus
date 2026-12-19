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

## M1 evidence contract (review only)

The offline model requires one ordered association, authentication, address,
DNS and uplink sequence and two distinct non-multiplexed pinned public-key
SSH successes. Each sample belongs to the same boot, policy revision, topology,
endpoint binding and observer generation. Endpoint means verified client plus
route, address assignment and key binding. Invalidate on reassociation, DHCP
change, rekey, observer restart, route replacement or any event gap. The
trusted producer must verify all bindings and signatures. Numeric tokens are
synthetic labels, never credentials. A common dependency between the protected
path and effects of the proposed action is a veto. Include bridge, firewall,
power, namespace and controller dependencies in that inventory. Explicit local
recovery and independent WAN containment are additional requirements.

The 60 second horizon and integer monotonic times are test assumptions only.
The entire proposed lease must fit the evidence window. Revalidate and fence
the generation at admission, commit and renewal. No live evidence producer,
operator override, network probe, reauthorization or approved TTL exists here.
Tests may report candidate_only. They must never authorize Edge. During a
live lease, failed proof initiates review, never deletion or exposure.

Edge #676 implements a temporary evidence-profile hold on ports 22, 8443 and explicitly
declared management ports across protocols. Unscoped management entries hold
all new disruptive actions and renewals. Keep the rollback loop running. Do
not shrink protected networks to evade the veto. The synthetic decision
binding must match all five epoch components of the window and its samples. No production positive path yet. This also withholds
defense on that scope. Do not deploy without independent origin containment,
full port inventory and an approved trusted issuer. Probe mode is outside this
candidate. The permanent conformance test must show unrelated hostile redirects
still work while the protected route survives.
