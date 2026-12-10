# ADR-0024 · Upstream Edge records reach Nexus through the intake

Status: **Proposed (2026-12-11).** Design only. Nothing here is implemented
on `main`. A prototype on `proto/field-console-netroles`
([#540](https://github.com/01rabbit/Azazel-Nexus/pull/540)) ran on the pilot
machine and showed the gap this ADR closes. Its workaround is described below
and rejected for `main`. This is a parallel design proposal under
[#190](https://github.com/01rabbit/Azazel-Nexus/issues/190). The prerequisites
in the [handoff](../temporal-advantage-handoff.md) (first light #478, then
First Defense #513) stand.

## Context

Nexus receives Edge records only through `edge_intaked`, and only from a
peer whose kernel-attested identity is `azedge` (the passive sensor) or
`azedgegateway` (the protected bridge, [ADR-0018](0018-gateway-observation.md)).
Records from any other peer are refused (`peer_refused`). Each record must
have the closed observe-only shape that Edge keeps for Nexus (Azazel-Edge
`main.rs`, Re521-04). Nothing watches the WAN side.

The prototype ran Edge 0.2.0 on the upstream interface as root, with
Suricata rules for scans and SSH brute force toward the gateway, and let it
redirect to a decoy. Edge wrote its decisions to its own `events.jsonl` and
its enforcement evidence spool, and forwarded nothing
(`AZAZEL_FORWARD_AI=false`). If it had forwarded, the intake would have
refused the root peer. In the overnight soak of 2026-12-11 the
upstream drills ran 15 rounds of scan and brute force. Edge's log held 167
records by the end, and none of them reached the explanation, `recent.json` or M.I.O. advice.

To show the loop anyway, the prototype added a root converter
(`tools/edge_decoy/edge_incidents.py`). Every 10 s it reads Edge's and the
decoy's files and writes rows of the `recent-incidents/v1` shape (no
addresses, a hashed id) to a runtime file. The advice watch reads that file
with `--edge-incidents`. The strict readers accept the rows, but they
bypass the intake's peer identity, the audit chain and the explanation
service. That is a side door, not a design.

Edge already has what a proper path needs: a forwarder that hands each
decision to a Unix socket without blocking detection, and a spool of what the
intake did not take (`undelivered`). It also writes an enforcement evidence
spool of what enforcement applied or refused.

## Decision (proposed)

1. **Upstream observation is a third Edge source, under its own account.**
   It is modelled on the gateway source in ADR-0018, with a proposed new
   account `azedgeupstream`. It captures on the signed WAN selector, which
   ADR-0018 already signs, with `CAP_NET_RAW` and an `AF_PACKET` socket for
   that interface only. It has no `CAP_NET_ADMIN` and no internet address
   family. It never runs as root.
2. **One path in: Edge's forwarder to the existing intake.** The intake adds
   the account to its peer allowlist and assigns scope `upstream` from the
   kernel peer identity alone. A record's own fields cannot claim a scope,
   and a record that names `upstream` from another peer is refused. The
   undelivered spool on the Edge side covers intake outages.
3. **Observe-only first.** Records keep the closed observe-only shape.
   An Edge decision to redirect or block is shown as "Edge would …", as
   AGENTS.md requires. Enforcement outcomes (`applied`, refused as a protected
   flow, cooldown of the release ledger, `planned_not_applied`) enter only
   after First Defense (#513) accepts Edge enforcement, and only through a
   versioned intake shape. Nexus then shows them as Edge's statements,
   unchanged, and derives no state of its own from them.
4. **Into advice by the ordinary path.** Upstream incidents follow intake →
   explanation → `recent.json` → M.I.O. advice. The advice watch gets no extra
   input and the frame's provenance vocabulary is unchanged. The prototype's
   converter and its `--edge-incidents` input are not carried to `main`.
5. **Governed by activation.** The new units are grantable units under the
   signed lease. Losing or replacing the WAN device withdraws the upstream
   scope for that boot, as ADR-0018 does for the gateway scope.
6. **Decoy records are not part of this.** What a decoy observed is its own
   record class under ADR-0023 (proposed in
   [#539](https://github.com/01rabbit/Azazel-Nexus/pull/539)) or its successor, kept apart from Edge's.

## Authority boundary

Edge's deterministic arbiter decides and enforces. The upstream source
observes and forwards. Nexus records, explains and shows. Nexus adds no
firewall rule and changes no Edge policy for this path, and it is never a
fallback when the upstream source is down. Status then reports the upstream
scope as absent, which must not read as "no attacks".

## Risks

- **Volume.** A WAN interface sees constant internet scanning. The intake
  budget, Edge's queue and the spool caps must hold under it, and the
  aggregation into incidents must not hide a targeted attack among the
  noise. In the prototype, grouping with a 30-minute gap folded separate
  drills into one incident; a 10-minute gap was used.
- **A hostile parse surface.** Suricata on the WAN parses attacker-chosen
  traffic, so the capture account is confined as described above.
- **External addresses.** Records name internet hosts. The intake keeps
  `src_ip` as Edge sends it, normalised (`edge_intake.py`); the prototype's
  rows carried no address, only a hashed id. A source address is an
  assertion, not an attribution.
- **Scope pressure** on first light and First Defense, bounded by the
  prerequisites above.

## Open questions for the owner

1. Should there be a new account, or should `azedgegateway` be widened to
   the WAN? This proposal prefers a new account so each scope can be
   withdrawn on its own.
2. May observe-only upstream intake come before First Defense? It is a new
   runtime, so by the handoff it waits for first light either way.
3. Does WAN capture need a new hardware gate identifier?
4. Which intake budget and aggregation gap should upstream use, and are they
   set by measurement on the pilot?
5. Is the enforcement-outcome shape (point 3) decided here, or in #513's own
   design?
6. Are upstream addresses kept and shown as the intake keeps them today, or
   reduced as the prototype did?

## Acceptance

From a separate host on the upstream network, run the scan and SSH brute
force drills. Each must appear in the intake ledger with scope `upstream`,
then in the explanation, `recent.json` and M.I.O. advice. Negative cases:

- a root process or another account sending upstream records is refused;
- an intake outage leaves the records in Edge's spool, and they are
  delivered afterwards;
- removing the WAN device withdraws the scope and status says so.

Record the ledger lines and the advice record for each case.
