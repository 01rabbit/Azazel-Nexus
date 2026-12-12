# M.I.O. advice and the linked loop's record protocol (ADR-0030)

Status: **implemented, not verified.** ADR-0030 is accepted (2026-12-12). Code, a rendered unit and unit tests
(`tests/unit/test_mio_advice.py`) only. Nothing here has run on a systemd host
or on the target hardware, and no model has answered through the product unit.
Not part of first light: the unit is off unless the signed lease names it, and
no first-light step depends on it. Design and the owner's decisions:
[ADR-0030](adr/0030-linked-loop-fabric-protocol-mio-advice.md).

## What the unit does

`azazel-mio-advised.service` (account `azmioadvice`, `az-mio-advised`) polls the
explainer's recent-incidents snapshot every 15 s and advises each new incident
once, at most two per poll. It reads the explainer's byte-identical copy in
`/var/lib/azazel/run/incident-recent-advice`, a leaf whose read-only group
`azincident-recent` only this unit carries; it is not a member of
`azazel-operator` (ADR-0030 Q3).

1. It reads the row through the explainer's strict reader
   (`incident_explain.read_recent_incidents`). The row carries only closed
   fields: state, count, severity, what Edge would do and why, technique ids.
2. It asks Knowledge Lite, through the Lite read socket, for the techniques the
   incident names (`knowledge_client.lookup_context`, 0.5 s).
3. It offers each record to the loop protocol (below): Edge's decision as a
   `Claim` (`deterministic_core`), each Lite row as a `Claim`
   (`knowledge_advisory`) and the situation as a `SituationFrame`.
4. It calls M.I.O. (`azazel_mio.AssistantCore`) with M.I.O.'s own situation
   frame and the Lite rows as `KnowledgeLiteAdvisory`. M.I.O. writes every
   prompt and validates every model answer; Nexus writes none
   (ADR-0022 Decision 0).
5. It offers M.I.O.'s answer as an `AdvisoryResult` and appends the advice to
   its ledger.

The unit reaches no Edge socket or configuration, and writes nothing that
intake, the explainer or the operations service reads. When Edge is degraded
or absent it still decides nothing.

## The model: deny by default

A model is used only when `/etc/azazel/mio-advice/model-pins.json` exists, is
owned by root, is not writable by group or others, is not a link, and names
one or two of the allowed models (`qwen3.5:2b`, `qwen3:1.7b`) with each one's
exact 64-hex digest:

```json
{"schema": "azazel-nexus/mio-model-pins/v1",
 "models": [{"name": "qwen3.5:2b", "digest": "<64 hex digits>"}]}
```

The installer creates the directory and no file. Without the file M.I.O.
answers without a model and the record says `no_model_pins`. With it, the
transport asks the model host on `127.0.0.1:11434` for its inventory, uses the
first pinned model listed there with the pinned digest and not marked remote,
and checks the digest again before and after each call. Any failure gives
M.I.O.'s model-free answer with one fixed reason (`mio_advice.FALLBACK_REASONS`).
This build ships no model host: that is ADR-0030's third slice (Ollama
`v0.40.22`, pinned by digest, from the offline bundle), granted on the pilot
only after HG-05 is measured.

## The loop protocol

`azazel_nexus.loop_protocol` names every record class that may cross between
the loop's parts. Each class names its pinned Fabric model, its producer, its
destination (only the advice ledger) and the authority word its record must
carry. `admit` refuses with a fixed word:

| Refusal | When |
| --- | --- |
| `unknown_record_class` | the class is not in the registry |
| `record_class_not_routed` | `deception.contact` and `edge.redirect_decision`, until ADR-0030 F2/F4 and ADR-0029's intake close |
| `fabric_unavailable` | the pinned Fabric is missing or another version; nothing passes unvalidated |
| `unknown_schema_version` | the record's `schema_version` is not the pinned model's own |
| `record_invalid` | the Fabric model, its directive scan or its canonical form refuses it |
| `authority_refused`, `claim_source_refused` | the record's authority or claim source is not the class's |

Every admission and refusal is a `loop.record` event in the advice ledger, with
the record's canonical digest (Fabric's `canonical_mio_json`).

## Records and paths

| Path | Owner | What |
| --- | --- | --- |
| `/var/lib/azazel/state/mio-advice/advice.jsonl` | `azmioadvice`, 0700 | hash chain (`audit.AuditLedger`): `loop.record`, `mio.advice`, `mio.advice.refused` |
| `/var/lib/azazel/run/mio-advice-status/status.json` | `azmioadvice:azazel-operator`, 2750 | the latest eight advice summaries (`azazel-nexus/mio-advice-status/v1`) |
| `/var/lib/azazel/run/incident-recent-advice/recent.json` | `azexplain:azincident-recent`, 2750 | the explainer's copy of its recent snapshot, written beside the operator's (0640) |
| `/etc/azazel/mio-advice/` | root, 0755 | the pin file, when an operator places one |

A `mio.advice` event (`azazel-nexus/mio-advice/v1`) carries `label:
advice-only`, `authority: none`, the display label 「AI 助言（M.I.O. 経由・端末内モデル・未検証）」
or 「決定論の案内（M.I.O.・モデルなし）」, the route requested and used, the model
and digest when one answered, the fallback reason when none did, the
hypotheses, evidence gaps and recommendations, and the Fabric advisory result
whole. `mio_advice.read_advice_event` refuses an event that claims any
authority, another label, an unknown fallback reason, or a model route without
a pinned name and digest. The ledger is verified at start; the unit refuses to
run on a broken chain.

## Not in this build

- Display in `azazel-nexus status` and the console (ADR-0030 slice 2). The
  units-status snapshot does not list the unit yet, for the same reason as the
  operations service: a new name would make the strict reader refuse earlier
  snapshots.
- The model host unit and its offline binary (slice 3).
- Decoy contacts and Edge redirect decisions as routed classes (slice 4).
- Retention of the advice ledger (one file, one event per admission).
- The value check of ADR-0022 (flagging ports and addresses in model text).
