# OS management boundary proposal for #653

Status: review only. No installer action or permission change. This proposal
narrows the SSH diversion scope of ADR-0029 for the alpha. It requires an
explicit candidate decision. The frozen release still pins Edge 0.2.3.

## Ownership and order

The OS baseline owns persistent ingress protection independently of temporary
Edge rules. Nexus reports evidence only. Edge owns temporary decisions, renewals
and reconciliation. Neither UI nor M.I.O. can write the baseline. Preserve
console recovery and a verified, disjoint protected management ingress.

Before enabling WAN exposure, require effective IPv4 and IPv6 coverage for
every WAN ingress and every local management listener, including TCP 22,
8443 and declared alternatives. Evaluate the original tuple before diversion
and the final local destination after translation. A direct WAN connection to
a decoy port also stays blocked. Do not block unrelated forwarded traffic.
Allow only reviewed web diversion to the web listener. Never infer permission
from a client IP, a wildcard listener, an empty role or a stale snapshot.

Keep the baseline effective across boot, link changes, reload, Edge exit,
evidence loss, lease expiry and rollback. Reject an incomplete replacement
before switching. Keep the last verified baseline and withhold WAN activation
if the boundary cannot be established. No blanket flush or automatic release.
If isolation is uncertain preserve local control, report the gap and stop.

## Acceptance before any deployment

1. Inspect effective OS policy separately from Edge state. Confirm independent
   ownership, hook ordering, both address families, complete interface roles,
   original and translated paths, and protection without Edge.
2. Preserve an existing protected management session and verify a second,
   independent pinned session. Confirm AP, address lease, DNS and uplink.
3. Require the effective web-only policy and both notify fallbacks. A missing
   policy may use legacy fallback. Refuse activation in that state. Verify
   management throttle and redirect vetoes even on default or invalid modes.
4. Reconcile old SSH leases and established flows against their exact owner.
   Verify containment before and after any separately approved release.
5. Repeat after restart, policy reload, loss of WAN observation and rollback.
   Record gaps as unresolved. A successful synthetic check cannot attest
   actual kernel policy, reachability or the behavior of a pinned binary.

## Offline review matrix

Run `python -m pytest tests/unit/test_management_boundary_review.py` in an
isolated copy. The model describes the outcome to demand from the OS baseline
for inbound original-direction TCP traffic. It has no authorization result.
Both original and translated ports matter, even when the destination address
changes without a port change. An authenticated management session and a
separately verified web lease remain external facts. A role conflict or
unverified input blocks acceptance. Forwarded traffic is outside this local
check and needs independent review. No OS rules are installed by these tests.

For inbound original-direction TCP to this host from WAN, require a block
by default, including unlisted listeners. The only exception to that expectation
is an owned web diversion from 80 or 8080 to 18080, which needs a separate
check. A missing or expired lease must never expose an origin web service.
Do not apply this model to reply traffic, transit traffic or protected clients.
