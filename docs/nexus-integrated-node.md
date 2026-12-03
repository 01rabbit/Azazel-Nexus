# Azazel-Nexus Integrated-Node Doctrine

## Definition

Azazel-Nexus is a **rugged Linux integrated node that independently completes the minimum defensive loop—judgement and tactical knowledge—and expands in depth through an external Knowledge node when one is available.**

Deception (the embedded Deception Lite and the external AZ-06 module) was part of this doctrine until 2026-12-02, when it was removed from the repository. It is not a target here; see [`AGENTS.md`](../AGENTS.md).

The normal Nexus baseline is not a degraded controller awaiting attachments. A single deployed node can:

```text
Detect -> Understand -> Decide (Edge) -> Explain -> Audit
```

AZ-04 Azazel-Knowledge is a capacity extension. It increases the depth and history of a complete Nexus; it does not supply capabilities that the core deployment lacks.

How the pieces below are connected without moving any authority is described
in [the integrated defensive loop](integration-loop.md): I0–I3 are implemented
(Edge Core observe-only, intake, explanation, operator status and audit).

## Integrated topology

```text
                         AZAZEL-NEXUS
                 Rugged Linux Integrated Node

 +-----------------------------------------------------------+
 | Operator Plane: touch UI / console / voice / audit         |
 |                         |                                  |
 |                  M.I.O. Dual Cognition                     |
 |                    local <-> remote assist                 |
 |                         |                                  |
 | AZ-01 Edge Core: evidence -> evaluate -> arbitrate -> act  |
 |          |                 |                  |            |
 |   Enforcement Plane          Knowledge Lite                |
 |                           embedded cache                  |
 +----------+-------------------------+----------------------+
            |                         |
      protected network        AZ-04 Full Knowledge
                               optional extension
```

## Role model

| Component | Role | Authority boundary |
| --- | --- | --- |
| AZ-01 Edge | Judgement | Sole authority for policy-bound decisions and enforcement intents. |
| M.I.O. | Cognition and explanation | Advisory only; cannot decide or actuate. |
| Knowledge Lite | Short-term tactical memory | Provides cited context; never an action authority. |
| AZ-04 Knowledge | Deep mission memory | Extends context and retention; never an action authority. |
| Nexus | Integration | Hosts the baseline and reports what each capability can do; holds no decision authority. |

## Embedded baseline

### Knowledge Lite

Knowledge Lite is an Embedded Tactical Knowledge Cache. It is sized for the field node's active mission, not for retaining an entire intelligence platform.

It retains:

- recent high-confidence indicators and behavioral patterns;
- recent incidents and attacker reactions;
- mission-local allow/deny knowledge and operator annotations; and
- a minimal, mission-relevant reference subset for techniques and vulnerabilities.

Typical retention is measured in recent days for indicators and a bounded number of observations for patterns and incidents. The exact limits are mission profile settings. Its output is a cited `ContextResult` with fields such as `seen_before`, `behavior_hint`, `ioc_match`, `recent_history`, and confidence. `recommended_action`, if present, remains advisory.

## External extension model

AZ-04 is additive and may be used simultaneously with Knowledge Lite.

```text
knowledge query:  fresh trusted AZ-04 + Knowledge Lite -> context merge
```

When AZ-04 is connected, it supplies broader history and richer retrieval. A priority filter synchronizes mission-relevant, signed tactical bundles back to Knowledge Lite. If the link is lost, the node continues from the last verified embedded context.

## Composition modes

A composition mode names **which optional modules are attached**. It is not a
capability state, and the two are never derived from each other — see
[capability model](capability-model.md) §1.1, which holds the same rule for the
resource profile.

| Composition mode | Composition | Meaning |
| --- | --- | --- |
| `CORE` | Edge only | Recovery, constrained, or topology-limited profile; deterministic protection continues. |
| `SELF-CONTAINED` | Edge + M.I.O. + Knowledge Lite | Normal standalone Nexus operation. |
| `KNOWLEDGE-EXTENDED` | Self-contained + AZ-04 | Deeper memory and context are available. |
| `FULL` | Self-contained + AZ-04 | All local and external mission capacity is available. |

The expected degradation path is explicit:

```text
FULL -> Knowledge Lite -> Local M.I.O. -> CORE
```

External loss never silently removes local knowledge. Local-model loss never removes the deterministic Edge Core.

**A composition mode is not a capability state.** The capability states are
`CORE`, `LITE`, and `FULL` ([capability model](capability-model.md) §1), and
they are the outcome of the four-dimensional intersection. What is *attached* is
part of the verified asset set — one dimension of that intersection, not the
product of it. A `KNOWLEDGE-EXTENDED` node whose interfaces are uncommissioned
reports the capability state `CORE`, and that is the intended case rather than a
contradiction: attaching a module supplies capacity, and capacity is not
capability.

`CORE` and `FULL` appear in both vocabularies, which is what makes the two easy
to confuse. In this section they name compositions; in
[capability model](capability-model.md) §1 they name capability states. A
document that uses either word must say which it means. `SELF-CONTAINED`
and `KNOWLEDGE-EXTENDED` are composition modes only and are never capability
states.

Composition modes are **not authority levels** either. Azazel-Edge's
deterministic arbiter holds the same and only decision and enforcement
authority in `CORE`, `SELF-CONTAINED`, and `FULL` alike. Degradation removes
optional capacity; it never removes, transfers, or expands authority, and an
optional component's failure never blocks the deterministic control path.

## Deployment and service boundaries

The rugged PC baseline provides TPM 2.0 where available, encrypted storage, and
battery-supported operation. A self-contained Nexus needs a `lite` resource
envelope or better — 15360 MiB of usable RAM after firmware reservation or
more, with 4 cores / 8 threads and 512 GB encrypted NVMe as companion hardware;
6+ cores / 12 threads, a `standard` envelope, and 1 TB NVMe suit sustained field
work. That figure is the `lite` boundary from
[capability model](capability-model.md) §2 restated, not a second requirement:
16384 nominal minus the 1024 MiB firmware-reservation allowance, so a machine
sold as 16 GB reaches it. Meeting it is a statement about the hardware class
only, and remains subject to the measured Core reserve.

RAM and core count establish **capacity only**. Whether this node may capture
or enforce depends on interfaces commissioned to confirmed
logical roles, on verified assets, and on current trust and health — evaluated
independently and intersected. A high-memory host with no commissioned
observation role or no independent management path is observe-only. See [capability model](capability-model.md) and
[commissioning](commissioning.md).

Persistent content is separated by retention domain. The target layout is a
`/data/` tier:

```text
/data/evidence/          /data/audit/              /data/models/
/data/knowledge-lite/    /data/bundles/
/data/cache/
```

What is implemented today uses installer-owned leaves under `/var/lib/azazel/`
instead (`runtime/src/azazel_nexus_runtime/runtime_paths.py`): Edge evidence in
`edge-intake/`, the incident ledger in `edge-incidents/`, explanations in
`incident-explain/`, the audit chain in `state/audit/`, Knowledge Lite in
`knowledge/` and models in `models/`. Only mission packs
(`/data/azazel/mission-packs`) are named under `/data/`.

The module manager owns capability discovery, signature/compatibility verification, state reporting, and safe handoff between embedded and external services. It does not grant an external module control-plane access.

The units Nexus ships today (`packaging/systemd/`) for the embedded loop are:

```text
azazel-edge-core.service          Edge Core, observe-only (EDGE_BASELINE tier)
azazel-edge-probed.service        Edge package health and running probe
azazel-edge-intaked.service       receive-only Edge findings intake
azazel-incident-explaind.service  local incident explanation and audit forwarding
azazel-knowledge-lited.service    Knowledge Lite read service
azazel-mio-entryd.service         M.I.O. routing entry
azazel-mio-referenced.service     model-free playbook reference for the handoff
azazel-auditd.service             audit ledger
```

alongside the control units (`azazel-activated`, `azazel-commissiond`,
`azazel-watchdog`). (The model host `azazel-mio-locald` and the fetcher
`azazel-model-fetchd` left with [ADR-0016](adr/0016-remove-local-model-path.md).)
Every unit
except the activation controller is installed masked and preset-disabled
(`packaging/install.sh`, `packaging/azazel-nexus.preset`) and enabled only when
activation admits it.

**Planned, not implemented:** a module-manager unit and a context-merger
unit. Names such as `azazel-module-manager.service` and
`azazel-context-merger.service` are placeholders; no such unit exists in
`packaging/systemd/`, and `activation.CORE_UNITS` assigns enforcement and
module-manager units to slices that are not built yet.

## Operator visibility

The top-level UI presents actual capability rather than merely process health:

```text
SYSTEM      READY                 NETWORK    PROTECTED
EDGE        READY                 RISK       NORMAL
M.I.O.      CORE ONLY / LOCAL
KNOWLEDGE   LITE / LITE + FULL
```

This makes extension loss legible without suggesting that the node itself has ceased to be operational.

The screen above is the target. What exists today is the console
`azazel-nexus status`: the five-axis [integration view](integration-display.md),
followed by a separate `edge loop:` section (intake and explainer liveness,
recent incidents shown as "Edge would … (observe-only, not executed)" with
their citations) that never changes an axis.

## Design invariant

> **Nexus is not a device that becomes useful when modules arrive. It is a complete field node whose external modules increase depth and endurance.**

Completeness is about capability, not about contract ownership. The records
Nexus exchanges with Edge and Knowledge belong to Azazel-Fabric;
Nexus consumes them behind an exact release pin and adds no decision authority
of its own. See [contract ownership](contract-ownership.md).
