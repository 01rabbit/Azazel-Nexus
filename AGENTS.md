# Instructions for coding agents

This file is for AI coding agents (Claude Code, Codex and the like) and for the
people who brief them. Read it before planning any change. Where it disagrees
with an older document in `docs/`, this file wins; fix the document or say so
in the pull request.

## The one goal right now: first light

Development is narrowed to [first light](docs/first-light.md): run the
integrated loop I0–I3 once on the owner-ratified 8 GiB pilot machine, using only
the product's own procedure.

install → commissioning → activation → observe-only Edge Core → intake →
explanation → `azazel-nexus status` and the UI → audit

Tracking issue: [#478](https://github.com/01rabbit/Azazel-Nexus/issues/478).
The owner requires closure of the [Azazel #83](https://github.com/01rabbit/Azazel/issues/83)
audit and selective adoption gate for the pinned candidate before formal
hardware testing. Follow the
[preparation handoff](docs/first-light-preparation.md#開始ゲートの確認).
After first light the target is a linked loop of M.I.O. advice (including an
on-premises model), Knowledge, Edge and Deception, designed anew
([ADR-0015](docs/adr/0015-after-first-light-linked-loop.md), direction only).
It does not widen first light and does not lift the removal rules below; each
part needs its own design ADR before any code.
Work that this goal does not need is out of scope. Issues outside it were closed
with the `deferred-after-first-light` label; do not reopen or reimplement them
without an explicit request from the owner.

## Execution handoff and post-first-light target

Read [Temporal Advantage execution handoff](docs/temporal-advantage-handoff.md) before selecting work. It maps the active issues, dependencies, parallel design-only work, evidence, and PR handoff. Slow the adversary, accelerate the defender, preserve the mission; do not add features merely for breadth. #511 is the commissioned gateway correction prerequisite to First Light; a passive-only run is not gateway acceptance. After #478, #513 is the minimal First Defense milestone, then #190/ADR-0015 targets the standalone Edge + M.I.O. + Knowledge Lite + Deception Lite loop. Approved on-premises AI is part of the target, not current availability. External full nodes are optional. Parallel design proposals are allowed only as in ADR-0015; no new runtime or removal-rule exception before the corresponding approved ADR and prerequisites. This section does not widen First Light.

## Work selection and handoff for humans and coding agents

Before editing, read the current default branch, applicable AGENTS/CONTRIBUTING, accepted ADRs, active issue and its comments, dependencies and overlapping open PRs. Record the base SHA, issue, owner, scoped files, intended outcome, prerequisites, tests, stop conditions and expected evidence in the issue or PR. Claim a distinct work slice; coordinate if another worker already owns overlapping files. Do not treat an issue as blanket permission to bypass an accepted ADR or deploy on hardware. Where contracts disagree, record the conflict and seek the owning decision; do not silently choose a weaker interpretation.

Implement one bounded purpose per branch/PR. Read neighboring tests and preserve compatibility. Run applicable focused and regression tests, compare failures to baseline, and record exact commands, results, skipped/not-run cases, evidence paths and remaining blockers. Report changed files and dependency state, and give a next worker the next actionable step. A draft or green CI is not proof of hardware or efficacy. Never fabricate measurements, skip gates, disclose hardware identifiers, modify protected branch settings, merge without the required approval, or perform physical/production actions without explicit authorization.

## The rule that is never traded

Azazel-Edge's deterministic arbiter is the only security decision and
enforcement authority. Nexus observes, records, explains and shows. It never
makes a security decision, never enforces one, and never becomes a fallback
authority when Edge is degraded or absent. `CORE`, `LITE` and `FULL` are
capability states, not authority levels. See [CONTRIBUTING](CONTRIBUTING.md).

One owner-accepted exception ([ADR-0028](docs/adr/0028-operator-console-operations.md),
2026-12-12): Nexus may apply bandwidth limits that an operator set for a user
role. Such a limit makes no security decision, is never set or changed by
Nexus itself, is never derived from an alert, and never stands in for Edge.
The operator console's other operations (network roles, re-commissioning,
service restart, access point details) are operator actions through a
least-privilege service, not decisions by Nexus. Add no other.

## Removed: do not rebuild

Deception was removed on 2026-12-02: the embedded Deception Lite (decoys, the
decoy namespace and network helper, their AppArmor profiles, the `azdecoy`
account, the exposure tier and approval v3) and the external AZ-06 module.
With it went loop stage I4 (redirect to a decoy) and hardware gate HG-06.

- Do not add decoy, deception, exposure-tier or redirect code, units, accounts
  or documents, except the Edge-directed decoy of
  [ADR-0029](docs/adr/0029-edge-directed-decoy.md) (accepted 2026-12-12):
  Edge alone decides each redirect, the decoy holds no privilege and no
  network, no part runs as root, and the removed design's namespace helper,
  `azdecoy`, AppArmor, exposure tier, approval v3 and HG-06 stay retired.
  Anything beyond ADR-0029 needs its own ADR.
- No unit may hold `CAP_SYS_ADMIN`, run as root beyond the activation
  controller, or name an AppArmor profile; `ServiceProfile` refuses each.
  The one other root unit is the console re-commissioning helper
  `azazel-recommission@.service`
  ([ADR-0031](docs/adr/0031-console-recommissioning-signing.md) D2, owner
  2026-12-12): one fixed program (`az-recommission-step %i`) whose only
  argument is the instance name, checked against a fixed list of steps; no
  shell, no other program, no `Exec*` line beside `ExecStart`, no
  `[Install]`, no `CAP_SYS_ADMIN` or `CAP_NET_ADMIN`, no internet family,
  and it never writes the systemd tree, the bootstrap overlay, the
  once-claim or the grant markers. Only `azops` may start it, and only
  those instances, by polkit. It holds no signing key. `ServiceProfile`
  pins it whole and still refuses every other root unit; add no third.
- Some older documents (notably `docs/IMPLEMENTATION_SPEC.md`) still describe
  Deception, remote inference or local model inference as a target. Those
  passages are retired, not pending work.
- Edge itself may still report a redirect decision or a decoy port in its
  events. Nexus shows them as "Edge would …" and acts on nothing.

The decision, its date and the owner's choice are recorded in
[ADR-0012](docs/adr/0012-remove-deception.md). The removed code and documents
are kept on the branch `archive/pre-first-light`, at
`2c4fd61c51049122981cb8bd3afd4ccae364d840` (`main` before the clean-up). Read
them there for history; do not restore them to `main` without a new owner
decision (the ADR says how a restoration would have to be done).

A host that ran an older build may still carry Deception Lite residue.
`packaging/install.sh` refuses to install over it and the activation pass
reports the node unhealthy (`retired_deception`, from the common check in
`retired_residue`); the operator retires it by
hand ([operations](docs/operations.md#retiring-a-pre-first-light-deception-lite-install)).
Do not make either of them remove residue automatically, and never delete the
decoy's evidence or refusal logs.

The Knowledge Context full-node consumer was removed on 2026-12-02
([ADR-0013](docs/adr/0013-remove-knowledge-context.md)): the broker
(`knowledge-contextd`), its egress client and allowlist, the observation
service (`mio-contextobsd`, `mio.context.observe`), the clock lab and
commissioning proposal v4, and the periodic activation recheck with the
controller's stop authority over the broker.

- Do not add a full-node Context client, broker, egress path, observation
  verb or clock contract, and do not add a unit or verb that stops a unit:
  the controller masks and confirms inactive, and stops nothing.
  The one exception is the operator console's service restart
  ([ADR-0028](docs/adr/0028-operator-console-operations.md)): an operator
  presses it, for a fixed list of Azazel units, through the operations
  service; the controller still stops nothing.
  The second exception is the reboot of console re-commissioning
  ([ADR-0031](docs/adr/0031-console-recommissioning-signing.md) D3, owner
  2026-12-12): `azops` may ask login1 to reboot the machine
  (`org.freedesktop.login1.reboot` and `reboot-multiple-sessions` by polkit;
  not `reboot-ignore-inhibit`, not power-off), only within a run the
  operator started and confirmed, only after the stage is recorded and this
  boot's activation pass has run. It never starts or stops the activation
  controller; one pass per boot stays the controller's own condition.
- Approval retirement (a revoked operator's last granted approval) is the
  main pass's job now, not a separate root unit's; keep it there.
- The readers and displays of those records were removed too (PR2b): the
  `full_node_context` projection and trace, `technique_knowledge`,
  `technique_past_reference`, the full-context rows of the handoff and the UI,
  the `fabric_boundary` clock-lab readers and the lab clock candidate version.
  An older build's records are **accepted and not shown**: the strict readers
  still accept them, nothing displays them, and the ledger keeps them as
  written. Do not add a display back, and never delete or rewrite those
  records.
- Residue of the broker, the observation service and the recheck on an older
  host is refused by the same check as Deception Lite's (`install.sh`, and
  the health check `retired_knowledge_context`) and retired by hand
  ([operations](docs/operations.md#retiring-a-pre-first-light-knowledge-context-install)).
  Never make either remove it automatically, and never delete the broker's
  or the observation service's ledgers.

The remote inference transport and the remote M.I.O. opt-in were removed on
2026-12-02 ([ADR-0014](docs/adr/0014-remove-remote-inference.md)):
`mio-remoted`, its egress client and signed envelope, the `azremote` account,
the opt-in verbs and consent store on the entry service, the router's remote
attempt and recheck, and the activation capability for the transport. The
remote candidate followed (PR3b, same ADR): `Route` is the deterministic
handoff and the local model, `remote_trust` and the opt-in vocabulary are
gone, `FULL` no longer needs `remote_cognition`, the profile
`remote-disabled` is retired, and status and the UI show no remote line.

- Do not add a remote inference transport, an egress path for inference, an
  opt-in verb or a consent store. (The artifact fetcher, the last unit with
  an internet address family, left with ADR-0016; now none has one.)
- Do not add a remote route, a remote candidate, a remote capability, trust
  or topology dimension, or a remote line in status or the UI.
- An older build's capability records and operator snapshot (with `trust`,
  `topology` and remote health) are **accepted and not shown**:
  `mio_status.read_reasons` reads them and drops those dimensions. Its route
  rows that name the remote route or `remote-disabled` are verified with the
  chain and never read. Never delete or rewrite them.
- The SO-06 case `remote_path_unreachable` keeps its key and faults
  `mio.advise` (component `mio_entry`). Since ADR-0016 it costs no
  capability. Renaming it and R6 are tracked in #488.
- An older build's opt-in records (the route ledger's `mio.remote.opt_in*`
  rows, the consent store under `/var/lib/azazel/state/mio/remote-consent`) are
  **accepted and not shown**: entryd verifies the rows with the chain, never
  reads the store, and nothing displays either. Never delete or rewrite them.
- Residue of the transport on an older host is refused by the same check as
  the others (`install.sh`, and the health check `retired_remote_inference`)
  and retired by hand
  ([operations](docs/operations.md#retiring-a-pre-first-light-remote-inference-install)).
  Never make either remove it automatically.

Model fetching, offline model import, local model admission, the model host
`azazel-mio-locald` and the local route were removed on 2026-12-03
([ADR-0016](docs/adr/0016-remove-local-model-path.md)): `model-fetchd`, its
egress client, the Source Registry and the `azfetch` account; the model
catalog, import, acquisition and the model store; the admission kill switch,
loader and evidence reader with `az-nexus-model-admission`; locald with its
root pre-start `az-mio-identity`, the `azmio` account, the pinned llama.cpp
runtime, the supervisor, the embedding retriever and the generative slow lane;
`Route.LOCAL`, the AI attempts and fallback; the capability `local_cognition`;
the Mission Pack `model` kind.

- Do not add a model fetcher, model store, model admission, model host, AI
  route or slow lane. No unit is allowed an internet address family, and no
  unit has a privileged `ExecStartPre`.
- The entry service runs the model-free fast assessment in its own process
  and contacts no provider; its availability record is the fixed word
  `local_unavailable`, and the capability record keeps its shape.
- The status read model is `status-view/4` and its operator view
  `operator-view/3` (ADR-0007 D6); readers refuse earlier versions.
- An older build's records are **accepted and not shown**: route ledger rows
  with the `local` route or AI attempts, explanation records and recent rows
  with a slow analysis, a retained Mission Pack generation with a `model`
  component, a `hil-mio-campaign/v1` record. Never delete or rewrite them.
  locald's ledger `/var/lib/azazel/mio`, the fetcher's refusal records under
  `/var/lib/azazel/fetch/partial` and the explainer's generation results are
  evidence, not residue.
- Residue of the fetcher, the model host, their accounts, the model store and
  the admission store on an older host is refused by the same check as the
  others (`install.sh`, and the health check `retired_model_path`) and
  retired by hand
  ([operations](docs/operations.md#retiring-a-pre-first-light-local-model-path-install)).
  Never make either remove it automatically.
- M.I.O. advice is a premise of the product and is designed anew after first
  light ([ADR-0015](docs/adr/0015-after-first-light-linked-loop.md), direction
  only). Do not restore the removed code for it.

**Exceptions for M.I.O. advice
([ADR-0030](docs/adr/0030-linked-loop-fabric-protocol-mio-advice.md), accepted
2026-12-12 by the owner; it supersedes ADR-0022).** They name two units and
nothing wider:

- `azazel-mio-advised.service` (account `azmioadvice`) asks M.I.O.'s
  `AssistantCore` for advice on validated Edge incidents. M.I.O. writes every
  prompt and validates every answer; Nexus writes none. Its records are
  labelled `advice-only`, `authority: none`, and go only to its own ledger.
  It is the one unit with an internet address family: `AF_INET` only, pinned
  by name in `ServiceProfile` with `IPAddressAllow=localhost` beside
  `IPAddressDeny=any`, for the model host on `127.0.0.1`; the runtime's one
  egress module is its transport (`mio_model_transport.py`). A model is used
  only when the root-owned pin file names it with its exact digest; otherwise
  M.I.O.'s model-free path answers. The console's M.I.O. settings
  (ADR-0028 D6 c, written by `az-opsd` as `azops`) may only narrow the pins:
  fewer models, another order or none; never a model, a digest or a route
  the pins do not allow. It reads the explainer's recent
  snapshot from its own copy (`/var/lib/azazel/run/incident-recent-advice`)
  through the read-only group `azincident-recent`; it is never a member of
  `azazel-operator`.
- `azazel-mio-modeld.service` (Ollama `v0.40.22` pinned by digest and
  carried in the offline bundle, on `127.0.0.1`, account `azmiomodel`) is
  the model host the ADR allows. It is not built yet (ADR-0030 slice 3) and
  is not granted on the pilot until HG-05 is measured.
- Still removed: the model fetcher, a model store with import and admission,
  `Route.LOCAL` in the entry service, the explainer's slow lane,
  `local_cognition`, `AF_INET6` for any unit, an external model route, and
  every name the residue check refuses (`azmio`, `azazel-mio-locald`,
  `/var/lib/azazel/mio`, `/var/lib/azazel/models`). Both units are governed
  and off by default; neither runs during first light or HG-05.
- The linked loop's records are Fabric records, admitted by
  `loop_protocol` through `fabric_boundary`: unknown classes and versions are
  refused, and no destination is an Edge path.

## Being removed next: do not extend

This part is planned for removal next. Do not add features to it, and do not
make first-light work depend on it:

- the external integration broker (`integration_broker`).

Knowledge Lite (offline bundle import, read-only serving) stays: it is part of
the first-light loop. The model-free M.I.O. path (`FAST_ASSESS` and the
deterministic handoff) stays.

## Working in this repository

- Tests: `PYTHONPATH=src:runtime/src:tests/unit:. python3 -m pytest -q -p no:cacheprovider`
  (add `-n 8` with pytest-xdist). Some tests need a real Debian host, systemd,
  `dbus_next` or a reviewed install profile and fail in a plain container;
  compare against `main` before calling a failure yours.
- Units are rendered, not hand-edited: change `runtime/src/azazel_nexus_runtime/hardening.py`
  and run `tools/render_units.py`.
- The status read model is pinned by golden text in
  `tests/fixtures/status-view/` and by `tests/vectors/digests.json`. When a
  change to it is intended, regenerate both and add a `history` entry to the
  vectors with the reason; never edit an old history entry.
- Documents: run `python3 tools/check_docs_links.py`. Use the status
  vocabulary strictly (*target contract*, *implemented*, *verified*,
  *supported*). Nothing has run on the target hardware yet; do not write as if
  it had.
- Never put a machine's serial number, MAC address, TPM identity or asset ID
  in a document, a test fixture, a commit message or a pull request.
- Every rule in this file has a row in the
  [rule inventory](docs/development/agents-rule-inventory.md), which records
  what currently refuses a violation of it. Add a rule here and add its row
  there; `tests/unit/test_agents_rule_inventory.py` refuses a section of this
  file that has no rows.
