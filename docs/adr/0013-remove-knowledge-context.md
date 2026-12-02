# ADR-0013 — Remove the Knowledge Context full-node consumer, its broker path and the clock lab

Status: **accepted (2026-12-02), owner decision.** Recorded by PR2 of the
first-light clean-up. Retires [ADR-0010](0010-context-observation-unit.md)
and [ADR-0011](0011-clocklab-candidate-fabric.md).

## Decision

The full-node Knowledge Context consumer is removed from this repository, not
disabled. That covers:

- the broker `azazel-knowledge-contextd.service` (`az-knowledge-contextd`),
  its configuration, its mTLS egress client and egress allowlist
  (`az-knowledge-context-egress`), its cgroup reader, its socket and the
  `azknowledgeegress` account and `azknowledge-context-client` group;
- the model-free observation service `azazel-mio-contextobsd.service`
  (`az-mio-contextobsd`), the `mio.context.observe` verb on entryd, the
  `azmioctx` account and the `azmio-contextobs` group;
- the explainer's observation-origin query (`observe_context`), which now
  always records that no full-node rule exists (`rule_absent`);
- the periodic activation recheck (`azazel-activation-recheck.service` and
  its timer, `az-activation-recheck`) and the stop authority the controller
  held over the broker (`StopUnit`, the job read, the withdrawal). The
  controller is now the only root unit and can stop no unit;
- the clock lab: the candidate Fabric installer and lock under
  `packaging/offline/lab/`, the clock contract, the clock-health provider,
  commissioning proposal v4 (`clock_policy`) and `proposal-export
  --clock-policy`;
- the weekend lab scripts that drove the broker, and the commissioning
  bundle tools that built its inputs.

A retained commissioning proposal v4 is refused like a v3 (ADR-0012): it is
not restored and its signature verifies nothing. Commissioning again with a
proposal this build makes is the way forward.

## Who decided, and when

The owner, on 2026-12-02, in the session that narrowed development to
[first light](../first-light.md) ([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)).
`AGENTS.md` listed this path as "being removed next"; the owner asked to
continue with PR2 after Deception (ADR-0012).

## Why

- First light (I0–I3 on the 8 GiB pilot machine) does not use it. Knowledge
  Lite (offline bundle import, read-only serving) is the knowledge the loop
  uses, and it stays.
- It was the only governed unit that held an internet address family for
  knowledge, and the reason the root recheck and the controller's stop
  authority existed. Removing it removes a network egress, a root unit and a
  stop path.
- It depended on an unpublished Fabric candidate for its clock lab. Code that
  is present but cannot be installed from the pinned dependencies reads, to a
  person and to an agent, as pending work.

## The readers (PR2b)

The first pull request left the readers of the records that the removed
producer wrote: the `full_node_context` projection and trace on incident rows,
the technique answer and its past reference (`technique_knowledge`,
`technique_past_reference`), the full-context row of the handoff and the UI,
and the `fabric_boundary` readers of a clock-lab response. The second pull
request (PR2b) removed them, together with the lab clock candidate version that
only commissioning proposal v4 recognised.

The owner chose how an older build's records are treated (2026-12-02):
**accepted and not shown**. Concretely:

- The audit ledger keeps every record as it was written. Nothing deletes,
  rewrites or migrates it.
- A recent row or checkpoint that carries `full_node_trace`,
  `technique_past_reference` or `fast_assistance.full_node_context` is read
  without error; those keys are dropped from what is shown and are gone from
  each row the next time it is rebuilt.
- A ledger record whose `fast_assistance` carries the full-node keys or a
  `technique_knowledge` answer still passes the archive reader
  (`read_archived_fast_assistance`, `read_record(..., archived=True)`), so the
  handoff still reads the incident's explanations, without that part.
- Live boundaries are separate and strict. The local socket reply, M.I.O.'s
  entry service, the explainer's reading of an M.I.O. reply and every record
  the explainer writes go through `read_fast_assistance`, which refuses the
  retired keys and any Full Node Context status other than `not_queried` or
  `unavailable`. No new reply, record or row can carry them.
- When the explainer restarts on an older checkpoint, its recent rows are
  taken from the strict reader, so the old fields are dropped at load and are
  never written back into the next checkpoint or the UI's copies.
- The status view, the UI, the handoff package (every principal) and the
  Markdown show no full-node row. The golden status text did not change: no
  golden fixture carried one.
- `tests/unit/test_pre_pr2b_records.py` checks all of this against state the
  build before PR2b wrote with its own writers
  (`tests/fixtures/pre-pr2b-explain/`): a restart, the replay of a pending
  transition, a new transition and a second restart, then the recent rows,
  the UI's copies, `status`, `/api/view` and the handoff package of every
  principal, and the ledgers' bytes and incident chain. That build could no
  longer write `full_node_trace` or `technique_past_reference` (#481 removed
  their producer), so those two row fields are covered by rows of the shape the
  removed writer produced, not by its output.
- The rollback conversions for the explainer
  (`checkpoint_for_release_before_full_node_trace`,
  `checkpoint_for_release_before_past_reference`) stay, because an older
  checkpoint can still hold those keys.

## What changes in behaviour

- `full_context_from_observation` in the UI's capabilities was always false
  after the first pull request and is absent after PR2b.
- The explainer records `rule_absent` for full-node context on every
  incident and makes no observation request.
- Approval retirement moves from the recheck into the main pass. When the
  operator of the last granted approval N is explicitly revoked, the next
  pass raises the approval-sequence floor to N+1, confirms it and records it
  as a floor event (`activation.approval_retired`). N stays refused after the
  operator is enrolled again; a new approval above it grants. What changes is
  when: at the next pass, not within about 30 s between passes. A grant
  lasts for the boot, as for every other unit
  ([activation-observe-baseline §8.3](../activation-observe-baseline.md)).

## Where the removed work is

On the branch **`archive/pre-first-light`**, at
`2c4fd61c51049122981cb8bd3afd4ccae364d840`, as for ADR-0012:

```sh
git fetch origin archive/pre-first-light
git show 2c4fd61c51049122981cb8bd3afd4ccae364d840:docs/knowledge-context-consumer.md
```

Restoring any of it needs a new owner decision and should be re-derived from
the code as it is then, not reverted wholesale.

## What a host that ran an older build may carry

A host installed by an older build may still have the broker's and the
observation service's unit files (masked by that installer), the recheck
service and its enabled timer, their wrappers, the two accounts and groups,
the broker's commissioning directory and the socket directories, and a unit
may still be loaded or running. This build does not manage them, so it
refuses such a host with the check ADR-0012 introduced, now common to both
removed components (`retired_residue`): `packaging/install.sh` refuses to
install (asking the running systemd as well), and the activation pass reports
the node unhealthy (`retired_knowledge_context`) and grants nothing. A
location that cannot be examined refuses like a finding. The broker's and
the observation service's ledgers are audit evidence and never block. The
operator retires the rest by hand
([operations](../operations.md#retiring-a-pre-first-light-knowledge-context-install));
nothing is removed automatically.
