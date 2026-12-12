# Operational Memory Store — Nexus integration proposal

Status: post-First-Light design only; no runtime changes, no admission, no measured capability.

Canonical design: [Azazel-Knowledge PR #133](https://github.com/01rabbit/Azazel-Knowledge/pull/133). Knowledge owns OMS core and Obsidian-compatible Markdown object storage; Nexus owns integration. Fabric owns shared contracts. Existing Knowledge Lite read-only bundle, trust anchors and cache remain unchanged.

## Integration contract
- Consume existing Evidence Store / Incident Ledger through bounded asynchronous read-only adapter; preserve evidence digests, coverage, retention gaps and observe-only vs executed distinction.
- Do not add OMS to Edge decision/enforcement path or First Light I0–I3 acceptance. No requirement for Deception, AI, external Knowledge node, full-node broker, or Obsidian.
- Proposed dedicated azmemory account and az-operational-memoryd, fixed Unix socket /var/lib/azazel/run/operational-memory/oms.sock, peer credentials, closed bounded operations, no network/control credentials, separate /var/lib/azazel/operational-memory root. Paths/unit names subject to source review.
- Operator console and M.I.O. receive scoped advisory-only memory references, revision/digest, limitations and counterevidence; distinguish unavailable from no matches. Existing model-free mode remains valid.
- Reuse existing audit adapter; durable intent before trust widening, completion reconciliation, emergency revocation not blocked by audit outage.
- Obsidian reads sanitized exported snapshots only; edits via untrusted inbox. No plugin or Sync dependency.
- Provisional ceiling: 256 MiB RAM, 25% one CPU, 2 GiB total disk, 10k cards, P95 retrieval 200ms. These are targets not measurements. HG-05 and Core reserve admission precede activation; optional work shed before core. No synchronous dependency or resource contention allowed to impair Edge.
- Test stop/freeze, disk full, power loss, stale index, cross-mission access, audit failure, revocation, unchanged Lite, no control rights. Compare no memory/log search/local memory/transferred memory with held-out scenarios; do not claim automatic defensive improvement.

## Handoff / gates
Nexus work: OMS-010 evidence adapter, 016 local API/auth, 017 audit/resource admission, 018 UI/M.I.O., 021 physical HIL, 022 comparative evaluation; coordinate Knowledge and Fabric work in canonical design. Before operational integration: map actual Fabric types; settle key custody and audit crash protocol; establish rollback assurance limits; retention/deletion policy; measure HG-05; validate retrieval. Full source review and independent review outstanding. Conditional GO for isolated PoC only; production NO-GO. First Light remains the current priority.
