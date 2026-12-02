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

## What stays for now (PR2b)

The records that the removed producer wrote are still read: the
`full_node_context` projection and trace on incident rows, the technique
answer and its past reference (`technique_knowledge`,
`technique_past_reference`), the full-context row of the handoff and the UI,
and the `fabric_boundary` readers of a clock-lab response. Nothing in this
build writes a new one. They are removed by the next pull request (PR2b),
together with the golden status text that shows them, so that each change to
the status read model can be reviewed on its own.

## What changes in behaviour

- `full_context_from_observation` in the UI's capabilities is always false.
- The explainer records `rule_absent` for full-node context on every
  incident and makes no observation request.
- An approval whose operator is later revoked is still refused at
  verification (`OperatorTrust` refuses a revoked operator). What is gone is
  the recheck that raised the approval-sequence floor on its own between
  passes; the main pass still records the accepted grant and grants nothing
  while a retirement is pending. Whether the main pass should raise the floor
  itself is left to the owner.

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
service and its enabled timer, the two accounts and groups, and their state
and socket directories. This build neither installs nor removes them. The
recheck timer would start a service whose executable is gone, which fails
and changes nothing. The pilot machine is installed from a clean OS, so first
light does not meet this case; an operator reusing an older host retires them
by hand ([operations](../operations.md#retiring-a-pre-first-light-knowledge-context-install)).
