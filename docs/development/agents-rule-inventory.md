# AGENTS.md rule inventory

## 概要（日本語）

ルート `AGENTS.md` にある規則を一つずつ取り出し、根拠 ADR、適用範囲、**現在それを
拒否している機構**、再構成後の移動先を記録した追跡表。[#626](https://github.com/01rabbit/Azazel-Nexus/issues/626)
B の最初の項目にあたる。検査の列は調べた結果であって希望ではない。`なし` と書いて
ある行は、文章しか規則を支えていない。

再構成は `RET` の 26 行（[retired capabilities](retired-capabilities.md)）と
`FLOW` の 11 行（[agent workflow](agent-workflow.md)）を移動して完了。`AUTH` の
3 行はオーナー判断で移動しない（2026-12-16、理由は下記）。規則の現在地は
`Destination` 列が示す。表の見出しは、この台帳を作った時点でどの節にあったかを
示すもので、移動後の位置ではない。

## What this is

Root [`AGENTS.md`](../../AGENTS.md) was 276 lines when this inventory was
written, and 191 of them — 69% — were the record of what was removed. The
restructure in #626 B wanted that weight moved out of the file an agent always
reads. Moving a rule out of the root file changes it from *always in context* to
*read if the agent thinks to look*, so before anything moved, every rule needed
to be written down with what actually holds it in place.

That record now lives in [retired capabilities](retired-capabilities.md), the
procedures in [agent workflow](agent-workflow.md), and the root file is 120
lines and 7,332 bytes, within the 100–150 target #626 B sets, with no
prohibition deleted to get there. Each move was checked against the revision
before it: all 185 non-blank lines of the removal record, and every sentence of
the procedures, are in the new document or restated in the root file. What
stayed behind is what an agent needs without opening another file — the root and
capability limit, the one permitted internet address family, the four
prohibitions the procedures sit around, the status vocabulary and the identifier
ban. `AUTH` has not moved yet.

This file is that list. One row per rule, in the order the rules appear in
`AGENTS.md`.

**The `Enforced by` column is the point.** A rule backed by a check that refuses
a violation can move anywhere; the check travels with the code. A rule backed by
prose alone is held only by an agent reading the sentence, so moving it out of
the root file weakens it. Those rows are marked `なし (prose only)` and they are
the ones the restructure must not move without first giving them an enforcement
or accepting the loss in writing.

The column names real artifacts. `tests/unit/test_agents_rule_inventory.py`
reads this file and fails if a named artifact does not exist, or if a section of
`AGENTS.md` has no row here.

### How a check was credited

A test that merely mentions a forbidden word is not a check. `local_cognition`
appears in no test file at all, yet it is enforced: `capability.py` declares
`RETIRED_CAPABILITIES` and `test_retired_vocabulary.py` reads that declaration
with `ast` and refuses any live vocabulary that gains the word. A grep over
`tests/` reports the opposite of the truth in both directions. Each row below
was credited only after finding the mechanism that refuses the violation.

### Destinations

| Key | Destination | What belongs there |
| --- | --- | --- |
| `ROOT` | `AGENTS.md` | the current goal, the absolute prohibitions, how to start and stop work, and links to the canon |
| `AUTH` | `docs/architecture/authority-boundaries.md` | Edge / Nexus / M.I.O. / Fabric responsibilities, authority and its exceptions |
| `RET` | `docs/development/retired-capabilities.md` | what was removed, what refuses its return, residue handling, re-introduction conditions |
| `FLOW` | `docs/development/agent-workflow.md` | work selection, coordination, PR, tests and evidence, stop conditions |
| `EXIST` | an existing canonical document | reuse; do not write a second roadmap |

`RET` and `FLOW` exist and hold their rules. **`AUTH` will not be written**
(owner decision, 2026-12-16): its three rules stay in the root file's authority
section, and the key row is kept so the destination the inventory considered is
still on the record.

## The rules

### `AGENTS.md` preamble and first light

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-01 | This file wins over an older document in `docs/`; fix the document or say so in the PR | — | every document | なし (prose only) | `ROOT` |
| R-02 | Development is narrowed to first light; work the goal does not need is out of scope | #478 | every change | なし (prose only) | `ROOT` + `EXIST` ([first-light.md](../first-light.md)) |
| R-03 | Azazel #83 audit and the selective adoption gate close before formal hardware testing | owner | hardware testing | なし (prose only) | `EXIST` ([first-light-preparation.md](../first-light-preparation.md)) |
| R-04 | ADR-0015 is direction only: it does not widen first light, does not lift the removal rules, and each part needs its own design ADR before code | [ADR-0015](../adr/0015-after-first-light-linked-loop.md) | every change | なし (prose only) | `ROOT` |
| R-05 | Issues closed `deferred-after-first-light` are not reopened or reimplemented without an explicit owner request | owner | work selection | なし (prose only) | `ROOT` |

### Execution handoff and work selection

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-06 | Read the Temporal Advantage execution handoff before selecting work | — | work selection | なし (prose only) | `FLOW` |
| R-07 | #511 commissioned gateway correction precedes first light; a passive-only run is not gateway acceptance | #511 | gateway work | なし (prose only) | `EXIST` ([temporal-advantage-handoff.md](../temporal-advantage-handoff.md)) |
| R-08 | No new runtime, and no removal-rule exception, before the corresponding approved ADR and its prerequisites | — | every change | なし (prose only) | `ROOT` |
| R-09 | Read the default branch, AGENTS/CONTRIBUTING, accepted ADRs, the issue and its comments, dependencies and overlapping open PRs before editing | — | every change | なし (prose only) | `FLOW` |
| R-10 | Record base SHA, issue, owner, scoped files, intended outcome, prerequisites, tests, stop conditions and expected evidence | — | every PR | なし (prose only) | `FLOW` |
| R-11 | Claim a distinct work slice; coordinate when another worker owns overlapping files | — | every PR | なし (prose only) | `FLOW` |
| R-12 | An issue is not blanket permission to bypass an accepted ADR or to deploy on hardware | — | every change | なし (prose only) | `ROOT` |
| R-13 | Where contracts disagree, record the conflict and seek the owning decision; never silently choose a weaker interpretation | — | every change | なし (prose only) | `ROOT` |
| R-14 | One bounded purpose per branch and PR | — | every PR | なし (prose only) | `FLOW` |
| R-15 | Run focused and regression tests, compare failures to baseline, record exact commands, results, skipped cases, evidence paths and blockers | — | every PR | なし (prose only) | `FLOW` |
| R-16 | A draft or green CI is not proof of hardware or efficacy | [hardware-gates.md](../hardware-gates.md) | every claim | partial — [`test_core_lite_integration.py`](../../tests/unit/test_core_lite_integration.py) states it as a test and pins the register's `hardware-unverified` / `unmeasured` words | `ROOT` |
| R-17 | Never fabricate measurements, skip gates, disclose hardware identifiers, modify protected branch settings, merge without the required approval, or perform physical or production actions without explicit authorization | owner | absolute | partial — only the hardware-identifier clause has a check, and only its MAC-address value (R-58); the other five nevers are not observable from inside the working tree | `ROOT` |

### The rule that is never traded

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-18 | Edge's deterministic arbiter is the only security decision and enforcement authority; Nexus observes, records, explains and shows, and never becomes a fallback authority when Edge is degraded or absent | [CONTRIBUTING](../../CONTRIBUTING.md) | absolute | partial — the product has no Nexus-side decision path to refuse; the boundary is held by [`fabric_boundary`](../../src/azazel_nexus/fabric_boundary.py) and by the absence of an arbiter, not by a check that names this rule | `ROOT` |
| R-19 | `CORE`, `LITE` and `FULL` are capability states, not authority levels | — | capability model | [`capability.py`](../../src/azazel_nexus/capability.py) `CORE_CAPABILITIES` and `_CAPABILITY_SOURCE`, pinned by [`test_retired_vocabulary.py`](../../tests/unit/test_retired_vocabulary.py) | `AUTH` |
| R-20 | The one authority exception: a bandwidth limit an operator set for a user role. Nexus never sets or changes it, never derives it from an alert, and it never stands in for Edge. Add no other | [ADR-0028](../adr/0028-operator-console-operations.md) | absolute | partial — [`test_opsd_netroles.py`](../../tests/unit/test_opsd_netroles.py) holds the operations service's shape; "add no other" is prose | `ROOT` |

### Removed: Deception (2026-12-02)

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-21 | No decoy, deception, exposure-tier or redirect code, units, accounts or documents, except the Edge-directed decoy of ADR-0029; anything beyond it needs its own ADR | [ADR-0012](../adr/0012-remove-deception.md), [ADR-0029](../adr/0029-edge-directed-decoy.md) | source and units | partial — [`test_decoy.py`](../../tests/unit/test_decoy.py) and [`retired_residue.py`](../../runtime/src/azazel_nexus_runtime/retired_residue.py) `DECEPTION` hold the unit and host shape; the exposure tier and approval v3 are declared in [`decoy_contract.py`](../../runtime/src/azazel_nexus_runtime/decoy_contract.py) `RETIRED_DECOY_NAMES` and [`activation_approval_v2.py`](../../src/azazel_nexus/activation_approval_v2.py) `RETIRED_APPROVAL_SCHEMAS`, guarded by [`test_retired_vocabulary.py`](../../tests/unit/test_retired_vocabulary.py); **documents are not scanned** | `RET` |
| R-22 | No unit holds `CAP_SYS_ADMIN`, runs as root beyond the activation controller, or names an AppArmor profile | [ADR-0012](../adr/0012-remove-deception.md) | absolute | [`hardening.py`](../../runtime/src/azazel_nexus_runtime/hardening.py) `ServiceProfile` raises on each; `AppArmorProfile` is a forbidden key; [`test_runtime_hardening.py`](../../tests/unit/test_runtime_hardening.py) | `ROOT` |
| R-23 | `azazel-recommission@.service` is the one other root unit, under ADR-0031 D2's fixed constraints; add no third | [ADR-0031](../adr/0031-console-recommissioning-signing.md) | absolute | `ServiceProfile` pins it whole and refuses every other root unit; [`test_recommission_helper.py`](../../tests/unit/test_recommission_helper.py) | `ROOT` |
| R-24 | Passages in older documents that still describe Deception, remote inference or local model inference as a target are retired, not pending work | [ADR-0012](../adr/0012-remove-deception.md) | documents | なし (prose only) | `RET` |
| R-25 | Edge may report a redirect decision or a decoy port; Nexus shows them as "Edge would …" and acts on nothing | [ADR-0029](../adr/0029-edge-directed-decoy.md) | display | [`test_decoy.py`](../../tests/unit/test_decoy.py) | `AUTH` |
| R-26 | The removed code lives on `archive/pre-first-light` at `2c4fd61`; do not restore it to `main` without a new owner decision | [ADR-0012](../adr/0012-remove-deception.md) | source | なし (prose only) | `RET` |
| R-27 | Deception residue on an older host is refused by `install.sh` and reported `retired_deception`; the operator retires it by hand. Neither may remove residue automatically, and the decoy's evidence and refusal logs are never deleted | [ADR-0012](../adr/0012-remove-deception.md) | hosts | [`install.sh`](../../packaging/install.sh), [`retired_residue.py`](../../runtime/src/azazel_nexus_runtime/retired_residue.py) `DECEPTION`, [`test_retired_residue.py`](../../tests/unit/test_retired_residue.py) | `RET` |

### Removed: Knowledge Context full node (2026-12-02)

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-28 | No full-node Context client, broker, egress path, observation verb or clock contract, and no unit or verb that stops a unit | [ADR-0013](../adr/0013-remove-knowledge-context.md) | source and units | [`retired_residue.py`](../../runtime/src/azazel_nexus_runtime/retired_residue.py) `KNOWLEDGE_CONTEXT`, [`test_activation_policy.py`](../../tests/unit/test_activation_policy.py), [`test_stage_runtime_entrypoints.py`](../../tests/unit/test_stage_runtime_entrypoints.py) | `RET` |
| R-29 | Exception: the operator console's service restart, for a fixed list of Azazel units, through the operations service; the controller still stops nothing | [ADR-0028](../adr/0028-operator-console-operations.md) | units | [`test_opsd.py`](../../tests/unit/test_opsd.py) | `RET` |
| R-30 | Exception: `azops` may ask login1 to reboot under ADR-0031 D3's conditions; it never starts or stops the activation controller | [ADR-0031](../adr/0031-console-recommissioning-signing.md) | units | [`test_recommission_helper.py`](../../tests/unit/test_recommission_helper.py) | `RET` |
| R-31 | Approval retirement is the main activation pass's job, not a separate root unit's; keep it there | [ADR-0013](../adr/0013-remove-knowledge-context.md) | units | `ServiceProfile` refuses another root unit (R-22, R-23) | `RET` |
| R-32 | The PR2b readers and displays are gone; an older build's records are accepted and not shown; do not add a display back, and never delete or rewrite those records | [ADR-0013](../adr/0013-remove-knowledge-context.md) | readers | [`test_pre_pr2b_records.py`](../../tests/unit/test_pre_pr2b_records.py) | `RET` |
| R-33 | Knowledge Context residue is refused by `install.sh` and `retired_knowledge_context`, retired by hand, never automatically; the broker's and observation service's ledgers are never deleted | [ADR-0013](../adr/0013-remove-knowledge-context.md) | hosts | [`install.sh`](../../packaging/install.sh), `retired_residue.py` `KNOWLEDGE_CONTEXT`, [`test_retired_residue.py`](../../tests/unit/test_retired_residue.py) | `RET` |

### Removed: remote inference (2026-12-02)

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-34 | No remote inference transport, egress path for inference, opt-in verb or consent store | [ADR-0014](../adr/0014-remove-remote-inference.md) | source and units | `retired_residue.py` `REMOTE_INFERENCE`, [`test_runtime_hardening.py`](../../tests/unit/test_runtime_hardening.py) | `RET` |
| R-35 | No remote route, candidate, capability, trust or topology dimension, and no remote line in status or the UI | [ADR-0014](../adr/0014-remove-remote-inference.md) | source | [`test_retired_vocabulary.py`](../../tests/unit/test_retired_vocabulary.py) over `routing.RETIRED_ROUTE_WORDS`, `capability.RETIRED_CAPABILITIES`, `mio_status.RETIRED_TOPOLOGY_REASONS`; [`test_routing.py`](../../tests/unit/test_routing.py) | `RET` |
| R-36 | An older build's capability records and operator snapshot are accepted and not shown; `mio_status.read_reasons` drops those dimensions; never delete or rewrite them | [ADR-0014](../adr/0014-remove-remote-inference.md) | readers | [`test_pre_pr3b_records.py`](../../tests/unit/test_pre_pr3b_records.py) | `RET` |
| R-37 | The SO-06 case `remote_path_unreachable` keeps its key and faults `mio.advise`; since ADR-0016 it costs no capability; the rename is tracked in #488 | [ADR-0016](../adr/0016-remove-local-model-path.md) | service objectives | [`test_service_objectives_records.py`](../../tests/unit/test_service_objectives_records.py) | `RET` |
| R-38 | An older build's opt-in records are accepted and not shown; entryd verifies the rows with the chain and never reads the store; never delete or rewrite them | [ADR-0014](../adr/0014-remove-remote-inference.md) | readers | [`test_pre_pr3b_records.py`](../../tests/unit/test_pre_pr3b_records.py), [`test_mio_entryd.py`](../../tests/unit/test_mio_entryd.py) | `RET` |
| R-39 | Remote transport residue is refused by `install.sh` and `retired_remote_inference`, never automatically | [ADR-0014](../adr/0014-remove-remote-inference.md) | hosts | [`install.sh`](../../packaging/install.sh), `retired_residue.py` `REMOTE_INFERENCE`, [`test_retired_residue.py`](../../tests/unit/test_retired_residue.py) | `RET` |

### Removed: the local model path (2026-12-03)

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-40 | No model fetcher, model store, model admission, model host, AI route or slow lane; no unit is allowed an internet address family, and no unit has a privileged `ExecStartPre` | [ADR-0016](../adr/0016-remove-local-model-path.md) | source and units | `ServiceProfile` raises on an internet family outside the ADR-0030 pin; `retired_residue.py` `MODEL_PATH`; [`test_runtime_hardening.py`](../../tests/unit/test_runtime_hardening.py) | `RET` |
| R-41 | The entry service runs the model-free fast assessment in its own process and contacts no provider; its availability record is the fixed word `local_unavailable` | [ADR-0016](../adr/0016-remove-local-model-path.md) | source | [`test_retired_vocabulary.py`](../../tests/unit/test_retired_vocabulary.py) over `local_advisory.RETIRED_FAST_ASSISTANCE_KEYS`; [`test_mio_entryd.py`](../../tests/unit/test_mio_entryd.py) | `RET` |
| R-42 | The status read model is `status-view/4` and the operator view `operator-view/3`; readers refuse earlier versions | [ADR-0007](../adr/0007-ui-read-leaves.md) D6 | readers | [`test_pr4_versions.py`](../../tests/unit/test_pr4_versions.py), [`test_ui_read_leaves.py`](../../tests/unit/test_ui_read_leaves.py) | `RET` |
| R-43 | An older build's local-route and AI-attempt records are accepted and not shown; locald's ledger, the fetcher's refusal records and the explainer's generation results are evidence, not residue | [ADR-0016](../adr/0016-remove-local-model-path.md) | readers | [`test_pre_pr4_records.py`](../../tests/unit/test_pre_pr4_records.py) | `RET` |
| R-44 | Local model path residue is refused by `install.sh` and `retired_model_path`, never automatically | [ADR-0016](../adr/0016-remove-local-model-path.md) | hosts | [`install.sh`](../../packaging/install.sh), `retired_residue.py` `MODEL_PATH`, [`test_retired_residue.py`](../../tests/unit/test_retired_residue.py) | `RET` |
| R-45 | M.I.O. advice is designed anew after first light; do not restore the removed code for it | [ADR-0015](../adr/0015-after-first-light-linked-loop.md) | source | `retired_residue.py` `MODEL_PATH` refuses the old names; the rest is prose | `RET` |

### The ADR-0030 exceptions for M.I.O. advice

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-46 | `azazel-mio-advised.service` is advice-only, `authority: none`, writes only its own ledger, and is the one unit with an internet address family: `AF_INET` only, towards `127.0.0.1`, pinned by name with `IPAddressAllow=localhost`; never a member of `azazel-operator` | [ADR-0030](../adr/0030-linked-loop-fabric-protocol-mio-advice.md) | units | `ServiceProfile` pins the unit whole and raises on any other shape; [`test_runtime_hardening.py`](../../tests/unit/test_runtime_hardening.py), [`test_mio_advice.py`](../../tests/unit/test_mio_advice.py) | `ROOT` (the `AF_INET` pin) + `RET` |
| R-47 | `azazel-mio-modeld.service` is the only model host the ADR allows; it is not built yet and is not granted on the pilot until HG-05 is measured | [ADR-0030](../adr/0030-linked-loop-fabric-protocol-mio-advice.md) slice 3 | units | なし (prose only) — the unit does not exist, so there is nothing to refuse yet | `RET` |
| R-48 | Still removed: the model fetcher, a model store with import and admission, `Route.LOCAL`, the explainer's slow lane, `local_cognition`, `AF_INET6` for any unit, an external model route, and every name the residue check refuses. Both units are governed and off by default; neither runs during first light or HG-05 | [ADR-0030](../adr/0030-linked-loop-fabric-protocol-mio-advice.md) | source and units | [`test_retired_vocabulary.py`](../../tests/unit/test_retired_vocabulary.py), `ServiceProfile` (`AF_INET6`, governed grant), `retired_residue.py` `MODEL_PATH` | `RET` |
| R-49 | The linked loop's records are Fabric records admitted by `loop_protocol` through `fabric_boundary`; unknown classes and versions are refused, and no destination is an Edge path | [ADR-0030](../adr/0030-linked-loop-fabric-protocol-mio-advice.md) | records | [`fabric_boundary.py`](../../src/azazel_nexus/fabric_boundary.py), [`test_mio_advice.py`](../../tests/unit/test_mio_advice.py) | `AUTH` |

### Being removed next

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-50 | Do not add features to the external integration broker, and do not make first-light work depend on it | owner | source | なし (prose only) — no check distinguishes an added feature from an existing one | `RET` |
| R-51 | Knowledge Lite and the model-free M.I.O. path stay: they are part of the first-light loop | #67 | source | [`test_core_lite_integration.py`](../../tests/unit/test_core_lite_integration.py) | `RET` |

### Working in this repository

| ID | Rule | Basis | Scope | Enforced by | Destination |
| --- | --- | --- | --- | --- | --- |
| R-52 | The test command is `PYTHONPATH=src:runtime/src:tests/unit:. python3 -m pytest -q -p no:cacheprovider` | — | every PR | なし (prose only) | `FLOW` |
| R-53 | Some tests need a real Debian host, systemd, `dbus_next` or a reviewed install profile and fail in a plain container; compare against `main` before calling a failure yours | — | every PR | なし (prose only) | `FLOW` |
| R-54 | Units are rendered, not hand-edited: change `hardening.py` and run `tools/render_units.py` | — | units | [`render_units.py`](../../tools/render_units.py) is the only writer; `ServiceProfile` validates what it renders | `FLOW` |
| R-55 | The status read model is pinned by golden text and by `tests/vectors/digests.json`; regenerate both, add a `history` entry with the reason, and never edit an old history entry | [ADR-0007](../adr/0007-ui-read-leaves.md) | status model | [`test_status_view.py`](../../tests/unit/test_status_view.py) and the golden fixtures under `tests/fixtures/status-view/`; the "never edit an old history entry" clause is prose | `FLOW` |
| R-56 | Run `python3 tools/check_docs_links.py` for documents | — | documents | [`check_docs_links.py`](../../tools/check_docs_links.py), run in CI as *Internal documentation links* | `FLOW` |
| R-57 | Use the status vocabulary strictly; nothing has run on the target hardware, so do not write as if it had | [hardware-gates.md](../hardware-gates.md) | documents | partial — [`test_readme_status.py`](../../tests/unit/test_readme_status.py) and [`test_packaging.py`](../../tests/unit/test_packaging.py) pin the words in the documents they cover; **no check reads an arbitrary new document**, and none can be written honestly (see the findings) | `ROOT` |
| R-58 | Never put a machine's serial number, MAC address, TPM identity or asset ID in a document, a test fixture, a commit message or a pull request | owner | absolute | partial — the MAC clause is held tree-wide by [`test_hil_preflight.py`](../../tests/unit/test_hil_preflight.py): `PRODUCTION_TREES` refuses any address but the null one across `src`, `runtime/src`, `docs`, `packaging`, `contract`, `tests/fixtures` and now the root documents, and the suite check holds `tests/`, `tools/` and `bench/` to IEEE 802's locally-administered bit. [`test_inventory_confidentiality_doc.py`](../../tests/unit/test_inventory_confidentiality_doc.py) covers one document completely and [`test_deployment_candidates_doc.py`](../../tests/unit/test_deployment_candidates_doc.py) holds the machine-name boundary; **a serial, a TPM identity, an asset ID, a commit message and a PR body are uncovered** | `ROOT` |
| R-59 | Every rule in `AGENTS.md` and in each document it moves rules to has a row in this inventory, recording what refuses a violation of it | [#626](https://github.com/01rabbit/Azazel-Nexus/issues/626) | this file | [`test_agents_rule_inventory.py`](../../tests/unit/test_agents_rule_inventory.py) — the one rule here that is fully machine-held, by construction | `ROOT` |

## What the inventory found

**Twenty-one of the fifty-nine rules are held by prose alone, and seven more
only partly** — twenty-eight in all. That is the number the restructure has to
reckon with, because those are exactly the rules that moving out of the root
file would weaken.

Four of the partly-held ones are absolute prohibitions:

- **R-17** — the six nevers (fabricate a measurement, skip a gate, disclose a
  hardware identifier, modify branch protection, merge without approval, act on
  hardware without authorization).
- **R-57** — the status vocabulary. A new document may say anything; no check
  reads one it does not already know by name.
- **R-58** — hardware identifiers, in a document, a test fixture, a commit
  message or a pull request.
- **R-21's exposure tier** — a removed term with no file and no account, so the
  residue check had nothing to look for.

By contrast, the removal rules are the best-held part of the file. `R-22`,
`R-23`, `R-28`, `R-34`, `R-35`, `R-40`, `R-46` and `R-48` are each refused by a
mechanism, not by a sentence — which is why #626's section C was proposed before
section B, and why the 191 lines of removal history are the easiest part to move.

### What was then closed, and what could not be

Of the four gaps named above, one was real and is shut, one turned out not to
be a gap at all and is corrected below, and two are recorded as open with the
reason — the alternative #626 B's own wording allows. The counts above are
unchanged: each of the four rules has several clauses, and none of them became
fully held.

**Closed — R-21's exposure tier.** The exposure tier and approval v3 are
declared in `decoy_contract.py` (`RETIRED_DECOY_NAMES`) and
`activation_approval_v2.py` (`RETIRED_APPROVAL_SCHEMAS`), beside the live
ADR-0029 contract and the live v2 schema, and `test_retired_vocabulary.py` now
reads `runtime/src/azazel_nexus_runtime` as well as `src/azazel_nexus` so that
both are guarded. Membership is exact, never a substring: `azdecoyshape` is a
live account of the current contract and contains the retired `azdecoy`, so a
substring check would refuse a current account — and a guard that fires on
correct code is one a reviewer is right to delete.

**Corrected — R-58's MAC clause was never a gap.** The row above originally
read that no check covered an arbitrary document or fixture. That was wrong,
and the error is kept here rather than quietly edited away, because it is the
one this kind of table exists to catch. `tests/unit/test_hil_preflight.py`
already held the clause: `test_no_device_identity_reaches_the_production_tree`
refuses any address but the null one across six trees including all of `docs/`,
and `test_every_address_in_the_suite_is_locally_administered` holds `tests/` to
IEEE 802's locally-administered bit — a manufacturer-assigned address, which is
what a real machine has, is globally administered, while every synthetic
address the repository carries sits in the range reserved for exactly that use.
The first inventory pass missed it because the module names neither "MAC
address" nor "serial"; it was found only when a replacement check, written in
ignorance of it, failed against it. The replacement was deleted rather than
kept: #626 C asks not to add a check that duplicates an existing one, and the
existing one is the stricter of the two.

**Closed — R-58's coverage holes.** The existing guard scanned no file outside
its six trees, so the repository's own documents — `AGENTS.md` among them, the
file that states this very rule — and `tools/` were unscanned. Both are now
covered by the same guard: the root documents under the strict rule, since they
carry no address today, and `tools/` under the bit rule, since
`tools/e2e_stages.py` carries a locally administered fixture address.

**Closed — `bench/`.** The finding that kept the evaluation corpora out is
fixed and the tree now joins the bit rule.
`bench/mio_quality/calibration/calib_frames.json` carried, twice, the textbook
example address whose first octet is `00` — globally administered, so one a
real adapter can have, which is what this repository's own standard refuses:
"a fixture address must be one no real adapter can have". Both are now the
locally administered address the unit tests already use for that same shape
(the leading octet becomes `02`, the rest unchanged). Frame `c28-newdev` keeps
its question, its wording, its labels and its position; the corpus still holds
sixty frames.

Nothing in the repository read the value. No test loads the calibration
corpora — `tests/unit/test_baseline_playbooks.py` reads `eval_set.json` and
nothing else under `bench/` — no label, expected result, acceptable or
dangerous class names the address, and no digest pins the file. The bench that
derived the thresholds from these frames was removed with the local model path
([ADR-0016](../adr/0016-remove-local-model-path.md)), so there is no
before-and-after run to compare: the recorded figures
([calibration evidence](../evidence/mio-threshold-calibration-2026-10-18.md))
are a dated container measurement that this tree cannot reproduce in either
state. A reviewer who wants the substitution checked against a model has to
rebuild that bench from the history first.

`ALSO_IN_THE_SUITE` names `bench` beside `tools`, and the suite check now globs
every file rather than `*.py`, because the corpora are JSON: with the old glob
the tree would have been named in the tuple and still scanned nothing.
Reverting the corpus makes the check fail on that file by name, which is how
the coverage was verified.

**Open — R-58's other values.** A serial number, a TPM identity and an asset ID
have no shape that distinguishes them from a commit SHA, an artifact digest or
a pinned version, all of which this repository is required to carry. The
confidentiality document's `\b[0-9a-fA-F]{12,}\b` works there only because that
document holds no values at all. A commit message and a pull request body are
not in the working tree, so no test can read them; they stay with the reviewer.

**Open — R-57.** It cannot be closed by a document scanner, and the attempt is
recorded so it is not made again:

- Pinning the `Status:` line to a vocabulary does not work. Only 88 of 178
  documents carry one — ADRs and evidence records have their own headers — and
  those 88 hold 54 distinct values written as prose. Requiring the line
  tree-wide would mean editing ninety files to satisfy a check, which is the
  check inventing the requirement.
- A denylist of claim words does not work either. `certified` and `qualified`
  occur in `SECURITY.md`, `docs/support-matrix.md` and `docs/architecture.md`
  inside the prohibitions and definitions themselves — "may be described as
  operationally certified or supported" is the rule, not a breach of it. A word
  hunt would refuse the documents that state the rule, and a guard that cries
  wolf gets switched off and takes its real coverage with it.

What holds R-57 today is the set of per-document guards, which cover the
documents where the claim would matter most: `README.md`, `support-matrix.md`,
`deployment-candidates.md`, `hardware-gates.md` and the packaging documents.

**Open — R-17's other five nevers.** Modifying branch protection, merging
without the required approval and acting on hardware without authorization are
not observable from inside the working tree at all; they are held by GitHub's
branch protection and by the owner's review. Fabricating a measurement and
skipping a gate are partly observable — the register's states and the evidence
records are in the tree — but a check would have to decide whether a number was
measured or invented, which is the reviewer's judgement, not a predicate.
Recording that here is the honest outcome: the rule stays, and nothing in the
repository pretends to enforce it.

### The order this suggests

1. **Done.** The two closable gaps are closed; the two that are not are
   recorded above.
2. **Done.** The 26 `RET` rows moved to
   [retired capabilities](retired-capabilities.md). Three constraints that the
   removal record carried stayed in the root file, because an agent writing a
   unit file reaches for them without opening another document: R-22 and R-23
   (root and capability limits, verbatim) and R-46's `AF_INET` pin, restated in
   one sentence with its full terms in the record. The 11 `FLOW` rows then moved
   to [agent workflow](agent-workflow.md), verbatim; R-56's bullet was split,
   because it carried the link check (procedure) and the status vocabulary
   (R-57, a prohibition) in one sentence, and only the first moved. `FLOW` is
   the weaker of the two moves: eight of its eleven rules are prose only, so what
   holds them is an agent reading the document. The four prohibitions their
   procedures sit around were kept in the root file for that reason.
3. **Closed without moving** (owner decision, 2026-12-16). The three `AUTH`
   rules stay in the root file. The measurement that led to the recommendation:
   all three are machine-held — R-19 by `capability.py`'s `CORE_CAPABILITIES`
   and `_CAPABILITY_SOURCE`, R-25 by `test_decoy.py`, R-49 by
   `fabric_boundary.py` — so moving them would cost no enforcement, which was
   the argument for the move. What it would cost is the sentence itself: R-19
   (*`CORE`, `LITE` and `FULL` are capability states, not authority levels*) is
   a clause of the authority paragraph, not an item beside it, and step 3's own
   condition was to keep that paragraph in the root file. The whole section is
   1,358 bytes, so the move would free roughly 600 from a file already inside
   the 100–150 line target. Six hundred bytes against the coherence of the one
   rule this repository calls never traded is not a trade worth making, and no
   ADR asks for the document. R-25 and R-49 sit under the authority section,
   which is where a statement about what Nexus may show and where a record may
   go belongs.
4. Leave every `ROOT` row where it is.

The restructure in #626 B ends here. `docs/architecture/authority-boundaries.md`
is not a pending document; reopening it takes a fresh owner decision.

The root file is 120 lines after step 2, within the 100–150 line target #626 B
sets, without deleting a single prohibition to get there. Line count is the
poorer measure here, since the procedures were long single-line paragraphs:
the root file lost 1,186 bytes to the `FLOW` move and only one line.

#626 B also asks what this costs in context. `CLAUDE.md` is one line, `@AGENTS.md`,
so the root file is what a Claude Code session loads on every turn.

| | bytes | tokens (bytes ÷ 4) |
| --- | --- | --- |
| before | 18,657 | ~4,700 |
| after the `RET` move | 8,518 | ~2,100 |
| after the `FLOW` move | 7,332 | ~1,800 |

That is 61% off the file an agent always has open. The 12,017 bytes of the
record and the 2,609 of the workflow are read when they are needed, which is the
trade #626 B describes: *always in context* for *read if the agent thinks to
look*. What makes the `RET` move tolerable is that most of the record is
machine-held — `retired_residue`, `ServiceProfile`, the `RETIRED_*` declarations
and their guard refuse the violations whether or not the document was read — and
the two constraints that are not were kept in the root file. The `FLOW` move has
no such backstop; it is accepted here in writing, as this file requires.

## Keeping this file honest

[`tests/unit/test_agents_rule_inventory.py`](../../tests/unit/test_agents_rule_inventory.py)
reads this file and fails when:

- a rule ID is missing, duplicated or out of order;
- a row names a file that does not exist;
- a heading in `AGENTS.md`, or in a document the restructure moved rules to,
  has no rules recorded under it here;
- a row claims an enforcement artifact that is not on disk.

It cannot check that a rule's description still matches the sentence in
`AGENTS.md`. That stays a reviewer's job, which is why the table quotes the rule
rather than paraphrasing it loosely.
