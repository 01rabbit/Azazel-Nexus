# ADR-0022 · M.I.O. on-device advice prototype (Ollama on loopback)

Status: **Proposed (2026-12-09), awaiting the owner's acceptance.** A
research prototype for the owner, not a product change. Apart from one hand-run
session of the prototype on the pilot node (one invocation per model), at the
owner's request (see *Pilot observation*), nothing here has run on the target
hardware, and that session is not first-light or hardware-gate evidence. It does not widen [first light](../first-light.md) and
does not lift the removal rules in [AGENTS.md](../../AGENTS.md); it is the
first, deliberately small, design step under
[ADR-0015](0015-after-first-light-linked-loop.md), which says each part gets
its own design ADR before any code. Until the owner accepts this record (and
it gains a "Who decided, and when" section like ADR-0012 to ADR-0016), it is
not an exception to AGENTS.md, and the change that carries
`tools/mio_advise.py` stays a draft and is not merged. M.I.O. linked-loop work
is tracked in [#190](https://github.com/01rabbit/Azazel-Nexus/issues/190).

## Context

On 2026-12-09 the owner asked for model-backed M.I.O. to come back in a
downsized form, and asked to see the idea working on the pilot node with
Ollama and a small Qwen model. [ADR-0016](0016-remove-local-model-path.md)
removed the earlier local model path (fetcher, admission, `azazel-mio-locald`,
the local route). That code is history, not a starting point, and this
prototype restores none of it: no unit, no account, no model store, no
admission, no route, no capability.

## Decision

0. **M.I.O. is the only gateway to a model (owner decision, 2026-12-10).**
   The owner decided that an AI model is reached only through M.I.O.
   (Azazel-MIO), which chooses how to use a model the product provides,
   while Nexus owns the transport and its authorization. The prototype was
   reworked accordingly, and this item takes precedence over Decisions 3 to 5
   where they differ:
   - `tools/mio_advise.py` no longer writes a prompt. It builds an M.I.O.
     situation frame (v2 of the pinned `azazel-mio`) from the closed fields
     of the incident only, hands the verified Knowledge Lite rows to M.I.O.
     as Knowledge Lite advisories (projected as the entry service's fast
     assessment does), and calls `AssistantCore(model=transport).explain`.
     M.I.O. compiles every prompt, validates every answer and falls back to
     its deterministic guidance. The tool renders M.I.O.'s output for the
     operator and records it; nothing else.
   - A route selector `ModelRoute` (`local`, `external`, `none`) is read
     from a root-owned file, `/etc/azazel/field-console/mio-route.json`
     (`{"schema": "azazel-field-console/mio-route/v1", "route": "local"}`,
     optional `"models"` narrowing the allowlist). Absent means `local`; a
     file that is not root-owned, is a link or is malformed means no model.
   - `local` is Ollama on loopback as M.I.O.'s structured transport, modelled
     on Azazel-MIO's `tools/real_model_smoke.py`: only `qwen3.5:2b` and
     `qwen3:1.7b`, only if the local inventory lists them as local models
     with a digest, the digest checked before and after each call, M.I.O.'s
     compiled response schema as Ollama's `format`, M.I.O.'s task names
     only and at most four calls per incident.
   - `external` is an interface only and is disabled: it refuses with
     `external_route_not_authorized` and sends nothing. Azazel-MIO's README
     allows an external model only with the owner's explicit permission, a
     classification of the information that would leave the host, an
     authorized destination and minimisation; in Nexus it also needs an
     accepted ADR, and AGENTS.md (ADR-0014) forbids an inference egress path.
     None of these exists. Enabling it is an owner decision.
   - When the local model is missing, refused or its answer is rejected,
     the record shows M.I.O.'s no-model result with `MODEL_NOT_AVAILABLE`
     and the reason. The field-console record is now
     `azazel-field-console/mio-advice/v2` (route requested and used, model,
     M.I.O. outcome, hypotheses, evidence gaps, recommendations, Knowledge
     techniques, unverified values), labelled
     「AI 助言（M.I.O. 経由・端末内モデル・未検証）」 or
     「決定論の案内（M.I.O.・モデルなし）」.
   - The pinned `azazel-mio` publishes model hypotheses, its unknowns and
     its next checks, but keeps the model's evidence-gap and recommendation
     prose inside its loop. The record therefore shows the hypotheses'
     missing evidence and M.I.O.'s unknowns as evidence gaps, and M.I.O.'s
     next checks as recommendations. The pin is not changed for this.

1. **What.** One standalone script, `tools/mio_advise.py`, run by hand by an
   operator from a checkout with Python 3.11 or later and the pinned
   `azazel-mio` (Decision 0), for example the Nexus venv's python:
   `/opt/azazel-nexus/venv/bin/python tools/mio_advise.py --text`. It reads one row of the
   recent-incidents snapshot the explainer already writes
   (`/var/lib/azazel/run/incident-explain-status/recent.json`, read through
   `read_recent_incidents`, read-only), builds a bounded prompt, asks Ollama
   for advice, and prints a JSON record (or text with `--text`). Further modes
   (2026-12-10): `--warm` loads the model and sends no incident data;
   `--incident-file` reads a demo input instead of the snapshot (Decision 3);
   `--watch` is Decision 8.
2. **Where it lives.** In `tools/`, not in the `azazel_nexus` package. The
   package may not import network modules
   (`tests/unit/test_boundary_static.py`); the prototype keeps that rule rather
   than carving an exception into it.
3. **Data in.** Only the closed fields of the recent row: incident id, state,
   count, severity, Edge's decision written as "Edge would …", the closed
   `policy_reason` word, and the techniques: Knowledge Lite citations by
   technique id and name; and from the deterministic explanation's fast
   assistance the next checks, the unknowns and each knowledge item's
   technique id, name and summary, all at most eight and as bounded by the
   strict reader. Each technique is sent once, in one `techniques` list: a
   fast-assistance item (with its summary) takes the place of the citation
   for the same technique, and a technique with neither is sent by its id
   alone. The explanation's summary is not sent: the strict reader
   allows only a fixed reference banner there, which says nothing about the
   incident. No address, no evidence digest, no citation text, no
   timestamp and no raw event text. The data sits inside an
   `<incident_data>` block with `<` and `>` escaped, and the instruction says
   that block is data, not instructions.
   *Grounding (2026-12-10).* For the technique ids the incident names (its
   list, its citations and fast knowledge, and ids written in the
   deterministic guidance text; at most eight), the script reads the
   installed Knowledge Lite bundle read-only, verified against the
   commissioned trust on that read as `lookup_context_reading` does, and adds
   each served technique's name, tactics and description (when the bundle
   has one; the current export policy leaves descriptions out) to its
   `techniques` entry. A Lite failure gives a fixed `knowledge_state` word
   and advice without those facts. The instruction tells the model to use
   only the given facts, to copy port numbers and addresses verbatim and to
   answer in Japanese under three headings: 状況 / 推奨する確認 / 根拠にした事実.
   *Demo input.* `tests/fixtures/mio-advise/demo-incident.json` is one
   recent row plus a fixed-vocabulary observation (a SYN from a
   protected-LAN client to the gateway's protected address, port 18080).
   A real row cannot carry a port, so the observation is the only place
   one comes from. The record says `input: demo` and the label says デモ入力.
4. **Model call.** `POST /api/generate` on a loopback IP literal only
   (`127.0.0.1` or `::1`; a host name, even `localhost`, is refused), plain
   HTTP, no proxy (an `http_proxy` in the environment is ignored), no
   redirects, 120 s timeout, `stream: false`, `think: false`,
   `keep_alive: 30m`, `num_ctx` 3072 and at most 320 answer tokens. A prompt
   whose estimated size would not fit is not sent (`prompt_too_long`),
   because Ollama would drop its beginning, which holds the instruction.
   Models are tried in order `qwen3.5:2b`, `qwen3:1.7b`; the next one
   only when Ollama answers 404. `qwen3.5:0.8b` is not used (see *Pilot
   observation*). The script sends only the names in a fixed allowlist, which
   is these two models; any other `--model` value is refused before any call
   (deny by default). Loopback only fixes the first hop, not where the data
   ends up: an Ollama cloud model, or a local alias of one, forwards the
   prompt off the host. The allowlist is a check on names, not on what a name
   points at; keeping those names on locally loaded models and blocking
   Ollama's own egress stay operating conditions (Decision 6).
5. **Data out.** A record with `schema: azazel-nexus/mio-advice-proto/v1`,
   `label: advice-only`, `display_label: AI advice (unverified)`,
   `authority: none`, the incident reference, the model, `prompt_sha256`,
   `state` (`advice` or `unavailable`) with a fixed `reason`, the advice text,
   `truncated`, `duration_ms` and `generated_at`. The text is untrusted: any
   `<think>` block is dropped, control characters are removed, and it is cut
   to 20 lines and 1200 characters. It is printed, and with `--output` also
   written to a new file (never overwritten; the target is checked before the
   model is called, written through a temp file and linked into place, and if
   that fails the record is still printed and the exit code is 2). It is never executed, parsed for
   commands or fed anywhere.
   *Value check (2026-12-10).* Every port number and IP address in the
   advice that the incident input does not contain is listed in
   `unverified_values`; the advice text is not changed. A real row carries
   none, so for real incidents every port or address the model writes is
   flagged. The record also carries `grounded_techniques` and
   `knowledge_state`. With `--write-dir` (default
   `/var/lib/azazel/field-console/advice/`) a field-console record
   (`azazel-field-console/mio-advice/v1`, label 「AI 助言（未検証・ローカルモデル）」)
   is written as `<UTC timestamp>-<incident id>.json`, mode 0644, through a
   temp file linked into place; demo records go to `demo/` beneath it with
   their own label.
6. **Ollama's own posture.** Ollama is a model host. No Nexus unit, profile
   or install step manages it, but that does not take it outside AGENTS.md:
   the ADR-0016 rule there says not to add a model host, and running Ollama
   on the pilot node conflicts with that rule. This record does not resolve
   the conflict. Running it on the pilot is allowed only if the owner accepts
   this record and approves the run as an exception, case by case. Any such
   run requires: the Ollama API bound to `127.0.0.1` only (`OLLAMA_HOST` not
   widened); models loaded offline beforehand, with no `pull` and no other
   egress while it runs; and Ollama stopped and removed afterwards.
7. **Kept apart from first light.** Neither Ollama nor a model is installed
   or running on the pilot during the first-light run or the HG-05 Core
   reserve measurement, and no first-light or hardware-gate evidence is
   recorded while either is present. A resident model would change the
   measured reserve, and the record would no longer describe the product
   alone. At other times the prototype runs on the pilot only under
   Decision 6, or on a separate machine.

8. **Watch mode (2026-12-10).** `--watch` polls the snapshot (at least
   every 5 s, default 15 s), advises each incident id once, oldest first,
   writes the field-console record, and remembers the id in a small state
   file whether or not advice came back. `tools/mio-advise-watch.service` is
   a sample unit for it: a dedicated non-root account with
   `azazel-operator` as supplementary group, no capability, `IPAddressDeny=any`
   and `IPAddressAllow=localhost`. It is not in `packaging/systemd`, not
   rendered by `hardening.py` and not installed. It needs `AF_INET` for
   loopback, which conflicts with the AGENTS.md rule that no unit has an
   internet address family; like Decision 6, it runs only if the owner
   accepts this record and approves the run. Reading the commissioned Lite
   trust needs the `azknowledge` group, which the sample does not grant.

## Authority boundary

Edge's deterministic arbiter stays the only decision and enforcement
authority. The script reaches no Edge path, no enforcement code, no socket of
the product and no ledger; it writes nothing the product reads. Its output is
advice for a person and is labelled so in both the JSON and the text form.
When Edge is degraded or absent the script still decides nothing.

## Failure behaviour

Ollama down, a missing model, a prompt too long for the context, an oversized, truncated or malformed reply, or an empty
answer gives `state: unavailable` with a fixed reason and exit status 3. A
model still busy after 120 s gives the reason `ollama_timeout`, not
`ollama_unavailable`: with `stream: false` Ollama sends nothing until it has
finished, so a slow model on a CPU-only node is not the same as Ollama being
down. The 120 s leaves room above the one observed answer time (*Pilot
observation*) for a cold model load or a longer answer. The
deterministic explanation, the handoff and Edge's decision are untouched
either way, because the script never changes them. A refused input (bad
endpoint, refused model name, unreadable or invalid snapshot, unknown incident) prints
`refused: <code>` and exits 2.

## Pilot observation

One hand-run session of the prototype on the pilot node's CPU (one
invocation per model), at the owner's request, reported during review on
2026-12-10. These are unverified observations, not measurements, and not first-light or hardware-gate
evidence. The session took place before this record existed, so it was not
made under Decision 6; it was the owner's own case-by-case exception. How
the API was bound, how the models reached the node and whether Ollama and
the models were removed afterwards were not reported and are not recorded
here. Under Decision 7, removal of Ollama and every model from the pilot
must be confirmed before any first-light or HG-05 evidence is recorded.

- `qwen3.5:0.8b` produced bad advice: it named controls that do not exist
  and said traffic had been refused, which Nexus cannot know. It is
  therefore not in the default list or the allowlist.
- `qwen3.5:2b` answered in about 31 s. The 120 s timeout is set from this.
  Its advice was weak and sometimes gave a wrong port number; that is why
  the advice stays labelled unverified and why the value check exists.
- The node had no incident yet, so the script answered
  `incident_not_found`; the demo input exists for that case.

## What this is not

- Not a product unit or service: the package and install add no systemd
  unit, account, socket, timer or privilege, and no Nexus unit gains an
  address family. The sample watch unit (Decision 8) and Ollama are placed
  by hand under Decisions 6 to 8 only.
- Not a restoration of ADR-0016's path, a route, `local_cognition` or a
  capability state change. `status` and the UI show nothing from it.
- Not model admission: which model runs, how it is pinned, and what it may
  cost in memory on the 8 GiB pilot are open, and need the HG-05 measurement
  that ADR-0015 names.
- Not Deception, and not a source of any action.

## Open questions

- Whether the advice record should go into an audited ledger and be shown
  in the UI, and under which label.
- Model pinning (digest), so that an allowed name cannot be an alias of a
  cloud or other model; resource limits and sandboxing for Ollama itself,
  and who installs and runs it on the node.
- Whether prompt and advice should be kept for later review of quality.
