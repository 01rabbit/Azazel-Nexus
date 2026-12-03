# ADR-0016 — Remove the local model path: fetching, admission, locald and the local route

Status: **accepted (2026-12-03), owner decision.** Recorded by PR4 of the
first-light clean-up.

## Decision

Local model inference is removed from this repository, not disabled. That
covers:

- the artifact fetch service `azazel-model-fetchd.service`
  (`az-model-fetchd`), its socket leaf `/var/lib/azazel/run/fetch`, its
  commissioning bundle and hand-off directories under `/var/lib/azazel/fetch`,
  the `azfetch` account and group, its pinned TLS egress client
  (`artifact_egress`, `spki`) and the signed Source Registry;
- the model catalog, offline model import, online acquisition and the
  `model-import-fetched` command, and the model store `/var/lib/azazel/models`;
- local model admission: the kill switch and loader (`model_admission`), the
  admission evidence reader, the `az-nexus-model-admission` command, the
  approval store `/etc/azazel/model-admission`, and the HIL embedding
  campaign runbook;
- the model host `azazel-mio-locald.service` (`az-mio-locald`), its root
  identity pre-start `az-mio-identity` and the tmpfiles rule for
  `/run/azazel-mio-identity`, its socket leaf `/var/lib/azazel/run/mio`, the
  `azmio` account and group, the pinned llama.cpp runtime (`llama-server`,
  `--llama-runtime`, `tools/install_llama_runtime.py`), the supervisor, the
  embedding retriever and the generative slow lane with its budget, journal,
  epoch and result store;
- in the route model, `Route.LOCAL`, the AI attempts and their fallback;
  in the entry service, the locald client, the admission read and the
  generation poll verb `mio.generation.result`;
- in the capability model, the capability `local_cognition` and the
  component `local_model`, with the degradation row `local_model_absent`;
- in the Mission Pack, the `model` component kind.

The removed code and documents (`docs/model-catalog.md`, `model-import.md`,
`model-acquisition.md`, `source-registry.md`, `mio-local-runtime.md`,
`mio-generation-admission-boundary.md`, `local-model-admission.md`,
`hil-runbooks/mio-admission.md`, `hil-runbooks/mio-runtime.md`) are in the
history before this change. The VM rehearsal rules that lived in §17 of the
admission runbook moved to [VM rehearsal](../hil-runbooks/vm-rehearsal.md).

**What stays.** The model-free M.I.O. path: the entry service, the playbook
reference, the deterministic handoff, and the shared model-free fast
assessment (`FAST_ASSESS`), which the entry service runs in its own process.
Knowledge Lite. The profile words (`core`, `local-only`,
`fastest-permitted`) and the shape of the capability record's `health.local`.

## Who decided, and when

The owner, on 2026-12-02 and 2026-12-03, in the session that narrowed
development to [first light](../first-light.md)
([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)). `AGENTS.md`
listed model fetching and local model admission as "being removed next". The
owner chose:

1. **One pull request** for the whole path.
2. **An older build's records are accepted and not shown**, as in PR2b and
   PR3b.
3. **Residue is handled as in PR1–PR3**: refused, reported, retired by hand,
   never removed automatically.
4. **Both `Route.LOCAL` and `local_cognition` go.** The route model has one
   route, and `FULL` no longer needs a cognition capability.
5. **The profile words and the shape of `health.local` stay.** Commissioning
   records and capability records keep their meaning.
6. **locald goes too.** It had been proposed to keep locald as the host of
   the fast assessment and remove only the inference. The review found that
   locald was never granted on any node (its wiring `local_model_provider`
   was never satisfied), and that the entry service has always run the fast
   assessment in its own process on such a node. Keeping locald would keep a
   unit, an account and a root pre-start that never ran.

The owner also decided that M.I.O. advice is a premise of the product, and
that it is designed anew, after first light, against the first-light
baseline: [ADR-0015](0015-after-first-light-linked-loop.md)
(accepted as direction; each part needs its own design ADR). This removal does not decide that design.

## Why

- First light (I0–I3 on the 8 GiB pilot machine) does not use it. The loop's
  explanations are the model-free fast assessment and the deterministic
  handoff.
- None of it could run. Admission was closed by a reviewed kill switch
  (`LOCAL_MODEL_ADMISSION_ENABLED = False`), HG-05 was unmeasured, no
  catalog or Source Registry was ever commissioned, and the fetcher and the
  model host were never wired, so never granted. The fetcher was the last
  unit allowed an internet address family. Code that is present and can
  never run reads, to a person and to an agent, as pending work.

## What changes in behaviour

- **No unit is allowed an internet address family.** `ServiceProfile` has no
  `is_artifact_fetcher` or `is_model_host` field and refuses `AF_INET` and
  `AF_INET6` for every unit; `EGRESS_EXEMPT` is empty. No unit has a
  privileged `ExecStartPre`.
- **Activation wires nothing.** `wired_capabilities()` is empty; no unit
  definition needs a capability.
- **The router only hands off.** `route_selection.select` returns the
  handoff with one `SELECTED` reading; every reply has `ai_attempts` 0. The
  pinned `mio.route` vector changes with it.
- **The entry service contacts no provider.** Its availability record is
  the fixed word `local_unavailable`, which is what the absent locald socket
  read on every node. It no longer records `local_refusal`. The fast
  assessment runs in process, as it did on every node before.
- **The explainer has no slow lane.** It polls nothing and stores no
  generation result; `slow_result_store` stays in its status as `None`, and
  the handoff package's `slow_advisory` block keeps its shape and is always
  unavailable.
- **The capability model.** `FULL` is every capability left
  (`extended_knowledge`, `knowledge_lite`, `edge_baseline`). The SO-06 case
  `remote_path_unreachable` still faults `mio.advise` (component
  `mio_entry`) and now loses no capability: the deterministic explanation is
  core. SO-06's own oracle (`so06_replay.EXPECTED_LOST`) says so. Renaming
  the case and R6 remain [#488](https://github.com/01rabbit/Azazel-Nexus/issues/488).
- **The cognition reading** has one state, `CORE ONLY`. The operator flow's
  provider-admission step says "no AI provider in this build (ADR-0016)".
- **The Mission Pack** refuses a candidate with a `model` component.

## Versions

ADR-0007 D6 makes removing a field a new major version. So:

- the status read model is `status-view/3`. `ui_model` and the UI's fixture
  loader accept `/3` only, and refuse `/1` and `/2`
  (`read_model_refused`);
- its operator view is `operator-view/3`, with two sections (cognition and
  resources), the inputs `core_reserve` and `mio_entry_record`, one
  operation (`profile`), and the provider state `unavailable` with the one
  reason `no_provider_in_build`. A reader of `/2` shows the section as
  pending (`section_version_unsupported`), and so does this build for `/2`;
- entryd's snapshot stays `mio-status/v2`: its shape did not change.

The golden text in `tests/fixtures/status-view/` and the vectors
`status.read_model` and `mio.route` are regenerated with a history entry.
`tests/unit/test_pr4_versions.py` runs the UI reader of the build before
(`6d0acdf`), kept verbatim under `tests/fixtures/pre-pr4-readers/`, against
this build's output and checks that it refuses it, and this build's reader
against `/1` and `/2`.

## Older records

- **Route ledger rows** that name the route `local`, AI attempts, a fallback
  or a retired cause are verified with the chain and never read
  (`routing.RETIRED_ROUTE_WORDS`). Capability records keep their meaning:
  `health.local` is read as written.
- **Explanation records** with a slow analysis, and the recent-incident
  snapshot's checked slow projection, are still validated by the strict
  readers and then dropped: nothing shows them. An entry reply that names
  the local route or carries a slow analysis is refused; this build's entry
  never sends one.
- **Explanation records of a local-route answer** are read as before by the
  record reader and kept as written, and nothing shows them (the owner's
  review of #490). Their text, route, AI label, generation method and model
  identity reach neither `status`, the UI nor the handoff package of any
  principal. In their place the handoff's ledger item and the recent row
  read `route: unavailable`, content `none`, no text, method
  `not_recorded`, and carry the failure code `retired_local_route`. The
  strict recent reader (`read_recent_incidents`) does the same to an older
  snapshot's local row, so `status`, the UI and the handoff's recent
  fallback all see the retired row; the explainer writes it back in that
  form when it restores such a window. The package's `model_identity` still
  says truthfully that the ledger names a model
  (`model_identity_not_included_in_package`). M.I.O. advice is to be
  designed anew (ADR-0015); this build's model-free fast assessment and the
  deterministic reference and notice are shown as before.
- **`retired_local_route` is a new failure code** in the closed vocabulary
  (`incident_explain.CODES`). A reader older than this build refuses a recent
  snapshot that carries it, as it would any unknown code; such a reader runs
  only after a downgrade, which then shows the snapshot as unavailable until
  the older explainer writes its own.
- **A retained Mission Pack generation** with a `model` component is still
  read, so a rollback to it is checked rather than refused unread
  (`mission_pack.RETIRED_KINDS`); a new candidate with one is refused.
- **A HIL embedding campaign record** (`hil-mio-campaign/v1`) and its provider behaviour records
  (`hil-on-host/v1`) remain readable through the historical validators in
  `hil_records`, including the six original provider behaviours.
- The retired approval purpose `local-model-admission` belonged to the
  removed admission store. No retained record reader uses this purpose.
- **Evidence kept where it is, never residue:** locald's ledger
  `/var/lib/azazel/mio`, the fetcher's refusal records under
  `/var/lib/azazel/fetch/partial`, and the explainer's generation results and
  journal. This build never reads, changes or removes them.
- `tests/unit/test_pre_pr4_records.py` checks the route ledger and entryd's
  snapshot against state the build before PR4 (`6d0acdf`) wrote with its own
  entry service, router and snapshot writer (`tests/fixtures/pre-pr4-mio/`,
  two requests that selected and attempted the local route): status and
  `/api/view` show none of it, and a restart, a request and a second restart
  only append, contact no provider and keep the chain.
  `tests/unit/test_evidence_refs.py` reads local-route explanation records
  that build's writers made (`pre-pr4-mio/local-replies.json`), and
  `tests/unit/test_pre_pr4_explanations.py` checks three such records and
  the recent snapshot that build wrote for them
  (`pre-pr4-mio/explanations.jsonl`, `recent.json`): no handoff package
  (root, operator, UI; ledger and recent fallback), no `status` text or
  read model and no UI view shows them, and the ledger keeps its bytes;
  `test_status_view.py`, `test_handoff.py` and `test_incident_explaind.py`
  cover the slow analysis; `test_mission_pack.py` the retained `model`
  component at the manifest reader.

## Residue on an older host

`retired_residue.MODEL_PATH` covers what an older build left: the two unit
files, their drop-ins and mask links, the wrappers `az-model-fetchd`,
`az-mio-locald`, `az-mio-identity` and `llama-server`, the fetcher's
commissioning and hand-off directories, the model store, the admission store,
the two socket leaves, the `azfetch` and `azmio` accounts and groups, grant
markers, running cgroups and (live, from the installer) a unit systemd still
holds. `packaging/install.sh` refuses to install over it and the activation
pass reports the node unhealthy (`retired_model_path`). The operator retires
it by hand
([operations](../operations.md#retiring-a-pre-first-light-local-model-path-install)).
Neither removes anything, and the evidence above is never residue.

## Restoring it

Not without a new owner decision. M.I.O. advice comes back through the
design in ADR-0015, reviewed against the first-light baseline: its own
units, accounts and any egress exception, its own admission and evidence,
and a route model and status read model that show it. Copying the removed
code back is not a restoration.
