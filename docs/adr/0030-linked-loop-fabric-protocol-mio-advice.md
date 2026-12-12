# ADR-0030 · The linked loop over Fabric records, with M.I.O. on-device advice in the product

Status: **Accepted (2026-12-12, owner decision).** Proposed and accepted on
2026-12-12; the owner's answers are in
[Owner decisions](#owner-decisions-2026-12-12). Nothing here is implemented
on `main` until the implementation pull request merges after this one. It is
the design ADR that [ADR-0015](0015-after-first-light-linked-loop.md) requires
for the M.I.O. part and for "the loop", and it does not widen
[first light](../first-light.md). It supersedes ADR-0022 (PR #538, closed,
never on `main`). The [AGENTS.md](../../AGENTS.md) exceptions below take
effect with the implementation pull request, which carries their text.

## Context

On 2026-12-12 the owner asked for M.I.O. to be built into the product, with
Knowledge, Deception, Edge and M.I.O. working as one loop and the Fabric common
protocol managed by Nexus. Three earlier records bound this:

- [ADR-0015](0015-after-first-light-linked-loop.md) (accepted as direction):
  the target after first light is Edge + M.I.O. (with an on-premises model) +
  Knowledge Lite + Deception; each part gets its own design ADR before code;
  Edge alone decides and enforces.
- [ADR-0016](0016-remove-local-model-path.md) (accepted): the earlier model
  path (fetcher, model store, admission, `azazel-mio-locald`, `Route.LOCAL`,
  `local_cognition`) was removed; no unit may have an internet address
  family; restoring it needs a new owner decision and its own units,
  accounts and evidence.
- ADR-0022 (PR #538, proposed, branch `proto/mio-ollama-advice`, not on
  `main`): a hand-run prototype. Its Decision 0 is an **owner decision
  (2026-12-10)**: a model is reached only through M.I.O. (Azazel-MIO
  `AssistantCore`), which compiles every prompt, validates every answer and
  falls back to its deterministic guidance; Nexus owns the transport and its
  authorization. The prototype used Ollama on a loopback IP literal, an
  allowlist (`qwen3.5:2b`, `qwen3:1.7b`), a digest check before and after each
  call, and a disabled external route.
- [ADR-0029](0029-edge-directed-decoy.md) (accepted): the Edge-directed decoy
  returns, off by default. Its implementation (PR #567) writes contact records
  (`azazel-nexus/decoy-record/v1`) but does not yet take them into intake
  (its D6 is listed there as not in that build).

### What Fabric's common protocol is, at the pin

Read from Azazel-Fabric `v0.10.0` (the pin, [ADR-0009](0009-fabric-pin-v0-10-0.md))
and from its `main` (five commits after the tag, none touching the families
below). Fabric publishes **record families**, not a transport:

| Family (module) | Records used by this loop | Wire version literal | Fabric status |
| --- | --- | --- | --- |
| `schema.evidence` | `EvidenceRef` | none (no version field) | stable since `v0.1.0` |
| `schema.audit` | `AuditEvent` envelope | none | stable; Fabric explicitly computes and verifies **no** chain (product-local) |
| `mio_contracts` | `SituationFrame`, `Claim`, `ClaimSet`, `AdvisoryResult` | `mio-situation-frame/v0.1`, `mio-claim/v0.1`, `mio-claim-set/v0.1`, `mio-advisory-result/v0.1` | **experimental**, "neither side exists", no compatibility promise; exact pin required |
| `knowledge_context` | full-node Context request/response | `knowledge-context-response/v1` | experimental; the full-node consumer was removed (ADR-0013) |
| `deception_contracts` | `InteractionObservation` | `interaction-observation/v0.1` | stable family, written for the AZ-06 package model |
| `effect_contracts` | `DefensiveEffectRef`, `EffectObservation` | `defensive-effect-ref/v0.1`, `effect-observation/v0.1` | stable since `v0.9.0` |

Every one of these is descriptive: `authority` is pinned to
`descriptive_only` or `advisory_only`, `AdvisoryResult` pins `executable`,
`may_request_followup` and `contains_links` to `False`, and
`assert_no_mio_directives` refuses command, approval and execution fields.
`knowledge_context.py` states the boundary directly: Fabric "does not
authenticate, sign, route, admit, infer or enforce". Canonical bytes are
`canonical_mio_json` (sorted keys, compact, `ensure_ascii=False`).

So **routing, admission, versioning and audit of these records are
product-local by Fabric's design**, not a gap. What *is* absent from Fabric,
and what this ADR does not invent in Nexus:

- **F1. No machine-readable registry of wire versions.** The
  feature-to-minimum-version matrix is prose. Nexus therefore reads each
  accepted version from the pinned model's own `schema_version` default; it
  does not restate the literals. Proposed Fabric change: a published
  `wire_versions()` table per family.
- **F2. No record for an Edge incident or an Edge redirect as Edge reports
  it.** Edge's events reach Nexus in Edge's own format through intake
  ([ADR-0024](0024-upstream-edge-records-through-intake.md)); Nexus projects
  them as a `Claim` (`source="deterministic_core"`) citing `EvidenceRef`s
  (`fabric_boundary.project_explanation`, already on `main`). Proposed Fabric
  change (with Edge as producer): an Edge decision/redirect fact record, or an
  agreed use of `effect_contracts.DefensiveEffectRef` for it.
- **F3. Azazel-MIO does not speak Fabric's `mio_contracts`.** The pinned
  `azazel-mio` (`4511f1fc`, no dependencies) has its own `MioSituationFrame`
  (v2) and `Assistance`; Fabric's `SituationFrame` and `AdvisoryResult` have
  no producer. Nexus becomes their first producer through an adapter in
  `fabric_boundary` (allowed by [CONTRIBUTING](../../CONTRIBUTING.md): Nexus
  may describe an adapter, not fork a model). Proposed change: Azazel-MIO or
  Fabric publishes the mapping, so it is written once.
- **F4. The product decoy does not fit `InteractionObservation` without
  invented identifiers.** The model requires `environment_id` and
  `package_id` from the removed AZ-06 package model. Proposed Fabric change:
  make them optional for an Edge-directed decoy, or agree on
  `effect_contracts.EffectObservation`. Until then decoy contacts are a
  declared record class that Nexus refuses to route (D2).

## Decision

D1. **The loop.** One direction, with no path back to Edge:

```
Edge (decides, enforces)  --events-->  intake / explainer  (Nexus: records)
Edge-directed decoy (ADR-0029) --contact records--> (D2, once routed)
Knowledge Lite (verified, read-only)  --advisories-->
M.I.O. advice unit  -- Fabric SituationFrame -> AssistantCore -> Fabric AdvisoryResult -->
advice ledger (hash-chained)  -->  status / console  -->  operator
```

Nothing in the loop reaches an Edge socket, the Edge configuration, intake's
write path, the explainer's ledger, the operations service or an enforcement
path. Edge's deterministic arbiter stays the only decision and enforcement
authority; when Edge is degraded or absent, the advice unit decides nothing
and its advice says what Edge would do, never what Nexus will do.

D2. **Nexus manages the loop protocol without gaining authority.** A closed
registry (`loop_protocol`) names every record class that may cross between
parts, with its Fabric model, its producer, its destination and its
authority word. For each record Nexus:

1. refuses an unknown record class (`unknown_record_class`);
2. refuses a `schema_version` other than the one the pinned Fabric model
   declares (`unknown_schema_version`), so a version change happens only with
   a Fabric re-pin under [ADR-0001](0001-fabric-pin.md);
3. validates the record with the pinned Fabric model through
   `fabric_boundary` (the single import site); a missing or different Fabric
   refuses (`fabric_unavailable`) rather than passing unvalidated records;
4. refuses an authority other than `descriptive_only` / `advisory_only`, and
   any directive field (Fabric's own `assert_no_mio_directives`);
5. routes an admitted record only to the destination the registry names (an
   append-only ledger), never to Edge;
6. records the admission or refusal, with the record's canonical digest
   (`canonical_mio_json`), in the advice ledger's hash chain.

Classes declared and routed in the first implementation slice:
`edge.incident_claim` (`Claim`, `deterministic_core`),
`knowledge.lite_advisory` (`Claim`, `knowledge_advisory`),
`mio.situation_frame` (`SituationFrame`), `mio.advisory_result`
(`AdvisoryResult`). Declared and **not routed** until their gaps close:
`deception.contact` (F4, and ADR-0029's intake of decoy records) and
`edge.redirect_decision` (F2). A record of a declared, not-routed class is
refused with `record_class_not_routed`.

D3. **M.I.O. advice is a product unit.** `azazel-mio-advised.service`
(account `azmioadvice`) reads the explainer's recent-incidents snapshot
(Edge incidents already validated by intake and the explainer) and asks
Knowledge Lite through its existing read socket. It builds M.I.O.'s
`MioSituationFrame` from closed fields only (no address, no raw event text,
as ADR-0022 Decision 3) and calls `AssistantCore(model=transport).explain`.
M.I.O. compiles prompts, validates answers and falls back; Nexus writes no
prompt. The result is projected onto Fabric's `SituationFrame` and
`AdvisoryResult`, admitted (D2), and appended to its own ledger with the
labels `advice-only` and `authority: none`. Each incident is advised once.

D4. **The model is optional and deny-by-default.** The route is read from a
root-owned file under `/etc/azazel/mio-advice/` that names each allowed model
**and its exact digest**. No file, a file that is not root-owned, a link, an
unknown model or a digest mismatch before or after a call means no model:
M.I.O.'s model-free path answers, labelled 「決定論の案内（M.I.O.・モデルなし）」,
with the reason. Allowed names are only those of ADR-0022 (`qwen3.5:2b`,
`qwen3:1.7b`); `qwen3.5:0.8b` stays out (ADR-0022 pilot observation). The
external route is not implemented ([ADR-0014](0014-remove-remote-inference.md)
holds).

D5. **The model host.** Ollama, as ADR-0022 used, run as a product unit
`azazel-mio-modeld.service` (account `azmiomodel`) listening on `127.0.0.1`
only, with models placed offline by the operator (no `pull`; the unit's IP
filter refuses every non-loopback address, which also blocks Ollama's own
cloud models). Considered and not chosen: llama.cpp's server on a Unix
socket, which would avoid an internet address family but restores the
pinned llama.cpp runtime ADR-0016 removed, and moves away from the runtime
the owner saw working. Whether Ollama can listen on a Unix socket is not
documented (unknown), so loopback TCP is assumed. The binary is carried in
the offline bundle with a pinned SHA-256; no installer step downloads it.
The model host is the **third** implementation slice; until it lands the
advice unit falls back on every incident unless the owner has approved a
hand-run host case by case (ADR-0022 Decision 6).

D6. **Privileges.** No unit runs as root, none holds a capability.

| Unit | Account | Families | Network | Groups | Writes |
| --- | --- | --- | --- | --- | --- |
| `azazel-mio-advised.service` | `azmioadvice` | `AF_UNIX AF_INET` | `IPAddressDeny=any`, `IPAddressAllow=localhost`; connects to `127.0.0.1:11434` only (an IP literal, no name resolution, no proxy, no redirect) | `azincident-recent` (read the recent snapshot only; Q3), `azknowledge-read` (Lite read socket) | its ledger and its status snapshot |
| `azazel-mio-modeld.service` (slice 3) | `azmiomodel` | `AF_UNIX AF_INET` (`AF_NETLINK` only if the runtime needs it; decided on measurement) | `IPAddressDeny=any`, `IPAddressAllow=localhost`; listens on `127.0.0.1:11434` | none | its model directory |

`azmioadvice` is not a member of `azazel-operator` (Q3). The explainer
writes a byte-identical copy of its recent snapshot into
`/var/lib/azazel/run/incident-recent-advice` (`azexplain:azincident-recent`,
2750; the file 0640), a leaf whose read-only group only the advice unit
carries; the operator snapshot and its group are unchanged. `azmioadvice` is also added to the
daemon accounts every operator socket refuses (`principal.DAEMON_ACCOUNTS`).

D7. **Off by default, and apart from first light.** Both units are governed:
they start only when the signed lease names them (grant markers), and the
first-light policy names neither. Neither Ollama nor a model is installed or
running during the first-light run or the HG-05 Core reserve measurement,
and no first-light or hardware-gate evidence is recorded while either is
present (ADR-0022 Decision 7, carried over).

D8. **Memory budget on the 8 GiB pilot.** HG-05 is **not measured**
([hardware gates](../hardware-gates.md)), so no budget here is a
measurement. The advice unit gets `MemoryMax=256M` like the other M.I.O.
units. The model host's cap is set only from the HG-05 result minus the
Core reserve; until then slice 3 ships with a provisional cap that the
owner sets (Q4), and the unit is not granted on the pilot. ADR-0022 reports
one unverified observation of `qwen3.5:2b` answering in about 31 s on the
pilot's CPU; no memory figure was recorded.

D9. **Display.** Status and the console show the latest advice per incident
as "M.I.O. advice", with its label, its route (`none` or `local`), the model
and digest when one answered, its fallback reason, and the line "advice
only; Edge decides". The status read model change follows ADR-0007 D6 and
regenerates the goldens and the vectors with a history entry (second
slice).

D10. **Older records.** ADR-0016's "accepted and not shown" rules are
unchanged: the removed route, `local_cognition`, locald's ledger and its
evidence stay as they are. The new unit uses none of the removed names
(`azmio`, `azazel-mio-locald`, `/var/lib/azazel/mio`, `/var/lib/azazel/models`,
`/var/lib/azazel/run/mio`), which the residue check keeps refusing.

## AGENTS.md exceptions requested

On acceptance, [AGENTS.md](../../AGENTS.md) gains these exceptions, each
naming this ADR, and nothing wider:

1. **"Do not add a model host, AI route or slow lane"** (ADR-0016): an
   exception for `azazel-mio-advised.service` (advice through M.I.O., one
   model route `local`, no slow lane in the explainer) and, in slice 3,
   `azazel-mio-modeld.service` (Ollama on loopback). The model fetcher, the
   model store with import and admission of ADR-0016, `Route.LOCAL` in the
   entry service and `local_cognition` stay removed; the digest pin file of
   D4 is the only model check.
2. **"No unit is allowed an internet address family"** (ADR-0016): an
   exception for exactly those two units, `AF_INET` only, pinned by name in
   `ServiceProfile` together with `IPAddressAllow=localhost`; no `AF_INET6`,
   no `AF_PACKET`. In the runtime boundary test, `EGRESS_EXEMPT` gains the
   single transport module, which may name `127.0.0.1` and nothing else.
3. **"`IPAddressAllow` is in no unit"** (`hardening._RESERVED_EXTRA_KEYS`):
   rendered for those two units only, value `localhost`, from the pinned
   profile rather than from `extra`.
4. **"No unit has a privileged `ExecStartPre`"**: unchanged; neither unit
   has one.

The integration broker stays frozen; nothing here touches it.

## First implementation slice and the rest

1. **This slice** (PR "feat/0030-linked-loop-mio"): the protocol registry and
   admission (D2), the Fabric adapters for `SituationFrame` and
   `AdvisoryResult`, the advice unit with its loopback transport, pin file,
   ledger and status snapshot (D3, D4, D6, D7), the AGENTS.md exceptions,
   and tests for the authority boundary, unknown versions, the
   allowlist/digest and the fallback.
2. Status and console display of the advice (D9), with regenerated goldens
   and vectors on Linux.
3. The model host unit, its offline binary and model placement (D5), after
   HG-05 and Q4.
4. Decoy contacts and Edge redirect decisions as routed record classes, after
   PR #567 and the intake of ADR-0029 D6, and after F2/F4 are answered.
5. Fabric-side proposals F1 to F4 (issues or PRs in Azazel-Fabric and
   Azazel-MIO), then a re-pin under ADR-0001 if any lands.
6. Hardware acceptance for the linked loop (ADR-0015 open question), on the
   pilot after first light.

## Owner decisions (2026-12-12)

The owner answered every question as recommended on 2026-12-12 and accepted
this ADR:

- Q1. **Accepted** as a product unit before first light completes, off by
  default: granted only when the signed lease names it, never during first
  light or HG-05 (D7).
- Q2. **Ollama** is the model host (D5, slice 3). Pinned release: Ollama
  `v0.40.22` (published 2026-12-05), asset `ollama-linux-amd64.tar.zst`,
  SHA-256 `6145ff43ff5238ad5ff4ddec271f45ab87e6f068dd6be8c288b95417e78c4bc2`
  as GitHub's release record states it; slice 3 downloads it on a build
  host, recomputes the digest and refuses on a mismatch. Delivery is
  offline: the archive is a pinned input of the offline bundle
  (`tools/build_offline_bundle.py`), verified by the bundle's own digest
  check, unpacked by the installer under `/usr/lib/azazel/ollama/`; no
  installer or unit step downloads anything, and Ollama's own update check
  and model pulls are unreachable under `IPAddressDeny=any`. Models are
  placed by the operator from removable media and pinned by digest (D4).
  The GPU libraries in the archive are unused on the pilot; whether slice 3
  strips them is decided there. A later release is a new pin with its own
  review.
- Q3. **A dedicated read-only group** for the recent snapshot
  (`azincident-recent`), not `azazel-operator` (D6).
- Q4. **No grant of the model host until HG-05 is measured** (D8); its cap
  is set from that measurement.
- Q5. **File F1–F4 now.** The coordinator files them in Azazel-Fabric and
  Azazel-MIO; this ADR does not depend on their answers for slices 1–3.
- Q6. **ADR-0022 (PR #538) is closed**, superseded by this ADR. Its
  prototype is not restored; Decisions 6 and 7 carried here (D5, D7) are
  the only parts kept.

The questions as asked:

- Q1. Accept M.I.O. advice as a product unit before first light completes,
  off by default and never granted during first light (as ADR-0029 Q1)?
- Q2. Ollama as the model host (D5), carried in the offline bundle with a
  pinned digest; which Ollama release?
- Q3. Read the recent snapshot through `azazel-operator` (D6), or add a
  dedicated read group the explainer writes for?
- Q4. The model host's memory cap before HG-05 exists, or no grant on the
  pilot until HG-05 is measured (recommended)?
- Q5. File F1–F4 as Fabric/Azazel-MIO issues now, or after slice 2?
- Q6. ADR-0022 (PR #538): close it as superseded by this ADR, or keep it
  open as the prototype record?

## Zero-trust check

| Control | Met by | Gap |
| --- | --- | --- |
| Identity per unit | own account per unit; operator sockets refuse `azmioadvice` by uid; Lite's read socket admits it by name | the loopback port is reachable by any local process (no peer identity on TCP); the advice unit checks the model's digest, not the listener's uid |
| Deny by default | no pin file, unknown model, digest change, unknown record class or version: refused or model-free | — |
| Least agency | advice only; no Edge, intake, explainer or ops write path; no capability; a dedicated read-only group for the one snapshot it reads (Q3) | — |
| Every operation recorded | every admission and refusal, and every advice, hash-chained; model, digest, route and fallback reason in each record | ledger retention is not decided (slice 2) |
| No static keys | no key, token or credential in either unit | not applicable |
| Isolation | `IPAddressDeny=any` + `IPAddressAllow=localhost`; no `AF_INET6`; no proxy, no redirect, IP literal only | Ollama's own sandbox under the shared hardening (`MemoryDenyWriteExecute=yes`) is not verified (slice 3) |

This control set makes model egress impossible at the systemd IP filter and
the address-family filter, not only harder; a local process impersonating
the model host on the loopback port is made harder (digest check), not
impossible, and that is listed as a gap.

## Consequences

- ADR-0016 is partly superseded on acceptance: a model host and one model
  route return under this ADR's names; everything else it removed stays
  removed.
- ADR-0015's "the loop" open question has a design; the hardware acceptance
  for it remains open.
- [contract ownership](../contract-ownership.md) §3.3 moves `SituationFrame`
  and `AdvisoryResult` from "published, not adopted" to "produced by the
  advice unit" in the implementation PR.
- Nothing here is verified on the target hardware.
