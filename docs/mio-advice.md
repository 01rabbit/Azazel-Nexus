# M.I.O. advice and the linked loop's record protocol (ADR-0030)

Status: **implemented, not verified.** ADR-0030 is accepted (2026-12-12). Code, a rendered unit and unit tests
(`tests/unit/test_mio_advice.py`, `tests/unit/test_mio_advice_display.py`) only. Nothing here has run on a systemd host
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

### The operator's settings (ADR-0028 D6 c)

The console's M.I.O. 設定 screen lets an operator narrow the pins, never widen
them. The operations service (`az-opsd`, account `azops`, not root) writes
`/var/lib/azazel/state/mio-settings/settings.json`:

```json
{"schema": "azazel-nexus/mio-advice-settings/v1",
 "route": "local", "models": ["qwen3:1.7b", "qwen3.5:2b"]}
```

`route` is `local` (one or two allowlisted models, each once, in the order to
try them) or `none` (`models` empty). There is no digest field and no
external route. Before each incident the unit reads the pins first and then
the settings (`mio_model_settings.narrow`):

| Pins | Settings | The unit uses |
| --- | --- | --- |
| absent or refused | anything | no model (`no_model_pins`, `model_pins_refused`); the settings are not read |
| loaded | absent | the pins as they are |
| loaded | `local`, models the pins name | those models in the operator's order, each with the pin file's digest |
| loaded | `none` | no model (`model_off_by_operator`); the host is not asked |
| loaded | refused, or naming a model the pins do not | no model (`model_settings_refused`); the host is not asked |

A settings file is refused when it is not a regular file owned by `azops`
(never root), when its group may write it or others may read, write or run
it (`0640` and narrower are accepted), when it is a link, larger than 1 KiB,
malformed, of another schema, or naming a model outside the allowlist or the
pins. Settings that no longer fit changed pins are refused whole rather than
partly used. The status snapshot's `model_pins` word is unchanged; the reason
is in each advice record's fallback reason.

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
| `/var/lib/azazel/state/mio-advice/segments/YYYY-MM-DD.jsonl` | `azmioadvice`, 0700 | daily segments of one hash chain: `loop.record`, `mio.advice`, `mio.advice.refused`; `retained-boundary.json` beside them once a segment is retired |
| `/var/lib/azazel/state/mio-advice/advice.jsonl` | `azmioadvice`, 0700 | slice 1's single file, if that build ran: verified and read at start, never written again, never pruned |
| `/var/lib/azazel/run/mio-advice-status/status.json` | `azmioadvice:azazel-operator`, 2750 | the latest advice for up to eight incidents (`azazel-nexus/mio-advice-status/v2`) |
| `/var/lib/azazel/run/ui-read/mio-advice/status.json` | `azmioadvice:azui`, 2750 | the console's byte-identical copy ([ADR-0007](adr/0007-ui-read-leaves.md)) |
| `/var/lib/azazel/run/incident-recent-advice/recent.json` | `azexplain:azincident-recent`, 2750 | the explainer's copy of its recent snapshot, written beside the operator's (0640) |
| `/etc/azazel/mio-advice/` | root, 0755 | the pin file, when an operator places one |
| `/var/lib/azazel/state/mio-settings/` | `azops:azmioadvice`, 2750 | the operator's settings (`settings.json`, 0640), written only by `az-opsd`; read by this unit through its own group |

A `mio.advice` event (`azazel-nexus/mio-advice/v1`) carries `label:
advice-only`, `authority: none`, the display label 「AI 助言（M.I.O. 経由・端末内モデル・未検証）」
or 「決定論の案内（M.I.O.・モデルなし）」, the route requested and used, the model
and digest when one answered, the fallback reason when none did, the
hypotheses, evidence gaps and recommendations, and the Fabric advisory result
whole. `mio_advice.read_advice_event` refuses an event that claims any
authority, another label, an unknown fallback reason, or a model route without
a pinned name and digest. The ledger is verified at start; the unit refuses to
run on a broken chain.

### The ledger's reader and retention (slice 2)

`azazel_nexus.mio_advice_ledger.read_ledger` is the strict reader. It refuses
a segment over 8 MiB or a retained total over 64 MiB before reading a line, a
chain that does not verify across segments (a segment deleted from the middle
is a break), a retained boundary in any shape but the one the writer writes,
an event type other than the three above, and any event outside its closed
shape (an advice event through `read_advice_event`, an unknown advice schema
included).

Retention is **30 days or 64 MiB, whichever comes first** (proposed, like the
decoy's contact records; an owner question in the slice 2 pull request). Whole
oldest segments are retired after their last link is written to
`retained-boundary.json`; the newest and the one being written never are. A
segment's age is held to the monotonic time this process saw pass, so a wall
clock that jumps forward cannot age the ledger out. A day's segment that is
full refuses the next append: nothing more is advised that day, and nothing
written is dropped.

## What status and the console show (slice 2)

After every poll the unit writes `azazel-nexus/mio-advice-status/v2`: the
fixed words `advice-only`, `authority: none` and the notice, whether the pin
file is absent, refused or loaded, whether Fabric was available, the ledger's
bounds and head, and for up to eight incidents the newest advice: its kind
(`model` or `deterministic`) and display label, the route, the model and its
digest or the fallback reason, what Edge would do, the Knowledge Lite
techniques M.I.O. was given, the hypotheses, the evidence gaps, the
recommended checks and the unverified values. `read_status_snapshot` refuses
anything else (v1 included). The read model carries it as the section
`mio_advice` of `status-view/4` (ADR-0007 D6, additive).

- `azazel-nexus status` prints one line for the unit and one per advised
  incident: label, kind, model or fallback reason, what Edge would do, how
  many hypotheses, gaps and checks, the Knowledge techniques, and the
  unverified values.
- The console's incident card on the SOC screen shows the block
  「◇ M.I.O. 助言（助言のみ・判断は Edge と運用者）」 with the same content and
  M.I.O.'s sentences as display text.

**Value check (ADR-0022).** Every port number and IP address in the advice's
hypotheses, gaps or checks that its input (Edge's claim and the Knowledge
Lite claims M.I.O. was given) does not carry is listed as
`not_in_advice_input`; the advice text is not changed. The explainer's row
carries no address and no port, so for a real incident every one the advice
writes is listed.

Nothing that reads the advice can act on it: only the advice unit, its store
and the status read model import the advice modules
(`tests/unit/test_mio_advice_display.py`), and no Edge, intake, explainer or
enforcement module names them.

## Not in this build

- The units-status snapshot does not list the unit yet, for the same reason
  as the operations service: a new name would make the strict reader refuse
  earlier snapshots.
- The model host unit and its offline binary (slice 3).
- Decoy contacts and Edge redirect decisions as routed classes (slice 4).
