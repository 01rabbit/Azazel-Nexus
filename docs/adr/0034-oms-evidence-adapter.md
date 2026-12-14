# ADR-0034 · OMS evidence adapter: what Nexus hands to the Operational Memory Store

Status: **proposed (2026-12-14)**. Design and synthetic fixtures only. The
owner asked on 2026-12-14 for the #572 design to start now; that request
starts the design work and does not approve any runtime. Nothing in this ADR
is implemented, nothing here has run on the pilot, and it changes nothing in
the [first light](../first-light.md) scope
([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)).
Tracking: [#572](https://github.com/01rabbit/Azazel-Nexus/issues/572)
(OMS-010). Parent design: Azazel-Knowledge #133 (Operational Memory Store),
tracking Azazel-Knowledge #134. Handoff summary:
[oms-evidence-adapter-spec.md](../oms-evidence-adapter-spec.md) and
[operational-memory-integration.md](../operational-memory-integration.md).

## Context

The Operational Memory Store (OMS) is owned by Azazel-Knowledge. It keeps
operator-approved memory cards and can export them as an Obsidian-compatible
vault. To be useful after an incident, a card has to point at the evidence
the incident was built from. That evidence lives in Nexus: the Edge intake
ledger, the incident ledger and the retained evidence store. OMS-010 is the
piece that lets OMS *refer to* that evidence without copying it, without
reaching into Nexus's stores, and without Nexus giving up anything it
guarantees today.

[ADR-0015](0015-after-first-light-linked-loop.md) fixes the direction (Edge,
M.I.O., Knowledge and Deception as one loop) and says each part needs its
own design ADR before code. [ADR-0030](0030-linked-loop-fabric-protocol-mio-advice.md)
fixed the loop's record protocol. This ADR is the design for the evidence
side of OMS only. The OMS service itself (OMS-016 local API, OMS-017 audit
and resource admission, OMS-018 UI and M.I.O.) is out of scope.

An offline probe already exists: `tools/oms_integration_fixture.py`
(`project`, `consume_batch`). It shows the projection and the
acknowledge-then-advance order on synthetic rows. This ADR states the
contract that probe was written against, and the fixtures added with it
(`tests/fixtures/oms-evidence-adapter/`) pin each case the contract names.

## Decision

### D1 — Authority does not move

Azazel-Edge's deterministic arbiter stays the only decision and enforcement
authority. The adapter reads records and hands out references; it never
decides, never enforces, and never becomes a fallback when Edge is degraded
or absent. A memory card that cites evidence is advice for a person. Nothing
the adapter emits is read by Edge, by the activation controller or by any
unit that can change the network.

### D2 — What one evidence reference carries

Each retained record maps to exactly one reference with these fields and no
others:

| Field | Meaning | Rule |
| --- | --- | --- |
| `evidence_id` | Opaque reference | Derived from the record's ledger identity (for Edge records, the record digest, as `fabric_boundary` does for `EvidenceRef`). Never a raw address, MAC, account, host name or serial. |
| `content_digest` | SHA-256 of the record bytes as retained | 64 lowercase hex. The adapter does not recompute a digest from a re-serialised form. |
| `source` | Producer that wrote the record | A fixed producer name (`edge-core`, `edge-intake`, `decoy`, `incident-explaind`, …). |
| `trace_id` | The record's own trace | Copied, never invented. Missing trace → the record is invalid (D7). |
| `observed_at` | When the producer observed it | RFC 3339 with an offset. The adapter's read time is not a substitute. |
| `availability` | `available` / `missing` / `expired` / `unavailable` | See D5. |
| `execution_state` | `would` / `executed` / `failed` / `unknown` | See D3. |
| `coverage` | `complete` / `partial` / `unknown` | See D4. |

Retention is expressed through `availability` and the ledger's own retention
metadata; the adapter keeps no copy of the payload. Every other field of the
source record — payload, addresses, user names, the decoy's login text —
is dropped by the projection, not filtered afterwards. Privacy is a property
of the projection's field list, so a new field in a source record cannot
leak through.

### D3 — "Edge would" is never "Edge did"

`execution_state` copies what the producer recorded. An observe-only Edge
decision is `would`; only a record that reports an applied action is
`executed`. The adapter never upgrades `would` to `executed` and never infers
execution from a later record. A card built on `would` evidence shows it as
"Edge would …", as Nexus does everywhere else.

### D4 — Producer status and forward gaps are kept

When a producer records that it could not see part of the period (a capture
drop, an intake gap such as `decoy.contact.gap`, an EVE rotation that was
not drained), that gap is itself a record and is projected like any other,
with `coverage: partial`. The adapter never closes a gap by interpolation,
and never reports `complete` coverage for a window that contains a gap
record.

### D5 — Missing is not empty

- *Empty*: the ledger is readable and has nothing new past the cursor.
  Status `empty`; the cursor does not move.
- *Missing*: a record the ledger index names cannot be read, or its retention
  has run out. It is projected with `availability: missing` or `expired`,
  acknowledged, and the cursor moves past it. The card shows the evidence
  as gone, not as never having existed.
- *Unavailable*: the ledger itself cannot be read (absent, refused, wrong
  owner or mode). Status `unavailable`; nothing is projected and the cursor
  does not move.

A ledger offset that is skipped (offset `n+2` after `n`) is neither: the
adapter stops at the hole and reports `gap_in_offsets` (D8).

### D6 — Read-only, bounded, asynchronous

- The adapter only reads Nexus's ledgers, through the same read-only paths
  the status reader uses. It never writes to, locks, truncates or rotates
  them.
- It polls; producers never wait for it. There is no backpressure path: a
  slow or stopped adapter cannot slow Edge intake, explanation or audit.
- Each poll reads at most 100 records and runs within a fixed time budget.
  Work beyond the budget is left for the next poll.
- It runs only after HG-05 is measured and only when the activation lease
  grants it, like every other operational unit. Until a later ADR says
  otherwise it has no unit, socket or account (#572).

### D7 — Acknowledge before advancing

The cursor is the last ledger offset the OMS candidate store has durably
taken. For each record in order:

1. Project it (D2). An invalid record — wrong type, missing trace, bad
   digest, an offset-less time, an unknown state word — is recorded as a
   refusal with its offset and reason, and the batch stops there. The cursor
   does not pass it until an operator retires it; it is not skipped silently.
2. Hand the reference to the candidate store. The store answers only after
   it has durably recorded one of: a new candidate, a duplicate, or a
   quarantined conflict.
3. Only then save the cursor to that offset.

A crash between 2 and 3 replays the record on restart; D8 makes the replay
harmless.

### D8 — Replays are stable and conflicts are quarantined

- *Duplicate*: same `evidence_id` and same `content_digest` → acknowledged,
  no second candidate.
- *Conflict*: same `evidence_id`, different `content_digest` → the store
  quarantines both, records the conflict, and acknowledges so the stream can
  move on. Neither version is shown as evidence until an operator resolves
  it. The adapter never picks the "right" one.
- *Gap in offsets*: the batch stops before the hole; status
  `gap_in_offsets`. Retrying later is safe because nothing past the hole was
  acknowledged.

Replaying the same ledger from cursor 0 produces the same set of candidates
and the same quarantine.

### D9 — What first light and Lite keep

The adapter adds no requirement to I0–I3, no new privilege, no dependency,
no network address family and no change to Knowledge Lite. If the adapter is
absent, stopped or refused, every first-light path and every status line
stays as it is today.

## Consequences

- OMS can cite incident evidence by reference, and a card can say when its
  evidence is missing, expired, partial, observe-only or in conflict.
- The probe in `tools/oms_integration_fixture.py` stops a batch by raising on
  an invalid record. D7 asks for a recorded refusal instead; the runtime
  adapter (a later change, after this ADR) must do that. The fixtures pin the
  intended outcome so the difference is visible.
- Nothing is measured. The resource ceilings in
  [operational-memory-integration.md](../operational-memory-integration.md)
  are targets until HG-05 runs on the pilot.

## Fixtures

`tests/fixtures/oms-evidence-adapter/` holds one synthetic case per rule:
observe-only (D3), missing and expired evidence (D5), producer gap (D4),
gap in offsets (D8), invalid input (D7), restart after a crash between
acknowledge and cursor save (D7/D8), duplicate (D8) and conflict (D8).
`tests/unit/test_oms_evidence_adapter_fixtures.py` runs each case through the
existing probe with an in-test candidate store and checks the outcome the
case declares. The fixtures contain no real addresses or identities; the
private-looking fields in them exist to prove the projection drops them.

## Not decided here (owner)

1. Where the candidate store keeps its durable cursor and quarantine (OMS-016
   storage, Azazel-Knowledge #134 G4 restore freshness).
2. Who may retire a refused record or resolve a conflict, and through which
   console operation.
3. Which ledgers are in scope first: the incident ledger only, or also the
   Edge intake and decoy contact ledgers.
4. The retention window OMS may assume before it marks a reference
   `expired`.
