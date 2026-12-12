# AZ-07 Azazel-Nexus - Cyber Operational Sustainment System

> **Codename:** `DOMINION`

![Azazel-Nexus DOMINION Banner](images/Azazel-Nexus_Banner.png)
[![CI](https://github.com/01rabbit/Azazel-Nexus/actions/workflows/ci.yml/badge.svg)](https://github.com/01rabbit/Azazel-Nexus/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/01rabbit/Azazel-Nexus)](https://github.com/01rabbit/Azazel-Nexus/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-support%20matrix-182E4C)](docs/support-matrix.md)
![Target platform: Debian 13 amd64](https://img.shields.io/badge/Target-Debian%2013%20%2F%20amd64-182E4C?logo=debian)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![SOC/NOC](https://img.shields.io/badge/Integrated-SOC%20%2F%20NOC-182E4C)
[![First Light: hardware pending](https://img.shields.io/badge/First%20Light-hardware%20pending-8290A0)](docs/first-light.md)

DOMINION represents the ability to maintain operational control and freedom of action within an explicitly authorized mission environment, even under cyber threats, disruption and resource constraints. It reflects Nexus's role in integrating SOC/NOC capabilities, supporting operator decisions and sustaining legitimate services. The name does not imply expanded enforcement authority: Azazel-Edge alone retains deterministic decision and enforcement authority.

## Cyber Operational Sustainment System

**Preserve Capability. Extend Endurance. Sustain the Mission.**

Azazel-Nexus is a field-deployable, integrated SOC/NOC system designed to sustain mission-critical operations under cyber threats, disruption, and resource constraints. Cyber Operational Sustainment is its purpose; security operations (SOC) and network operations (NOC) are its coequal foundational functions. Its target is a self-contained rugged Linux gateway that remains safe and useful when disconnected, preserves legitimate service, and provides auditable evidence for defensive and recovery decisions.

The objective is not maximum feature count, attack detection volume, or uptime at any cost. It is to maintain trustworthy mission capability for as long as required and feasible, within explicit security, safety, authority and resource limits. When continuation is unsafe, a controlled withdrawal and trusted recovery take precedence.

Temporal Advantage remains the defensive mechanism: slow harmful activity, accelerate correct defender response, and preserve legitimate service. Operational Sustainment is the higher-level outcome to be evaluated.

### Integrated SOC/NOC foundation (target contract)

| Function | Scope |
| --- | --- |
| SOC | Threat observation, detection, incident analysis, evidence and audit, and policy-bound Edge response when admitted. |
| NOC | Commissioned network observation, connectivity, interface and service-health evidence, fault diagnosis and recovery support within approved scope. |
| Operational Sustainment | Correlate security and network evidence with essential-service requirements, resource constraints and recovery options; report uncertainty and tradeoffs to the operator. |

Neither SOC nor NOC is an optional presentation layer. The integration must preserve their independent observations and expose conflicts without inventing a second decision authority. This is a bounded field capability, not a claim of parity with enterprise SOC/NOC suites or of implemented active network management. See [NOC observation](docs/noc-observation.md) and the capability table below for current evidence.

### Design principles (target contract)

- Minimalism: reuse existing mechanisms before adding features; require evidence of mission benefit and affordable lifecycle cost.
- Mission-first: identify essential services, minimum acceptable performance and interruption limits with the operator.
- Economy of defense: preserve scarce power, compute, storage, bandwidth and operator attention; protect the deterministic core reserve.
- Freedom of action: preserve authorized, reversible options rather than treating isolation as the universal response.
- Controlled degradation: shed optional work before essential functions; never weaken trust checks or expand authority.
- Trusted reconstitution: recover from independently verified artifacts and explicitly re-establish commissioning; never migrate trust blindly.
- Evidence before claims: measure mission outcomes externally where feasible, disclose missing observations, and distinguish software tests from physical evidence.

Nexus integrates, observes, records, explains and reports. **Azazel-Edge alone holds deterministic decision and enforcement authority.** M.I.O. and Knowledge provide advisory context; no model or sustainment estimator may authorize network actions. Azazel-Fabric owns shared contracts.

See [Operational Sustainment research and design proposal](docs/operational-sustainment.md) for the research lineage, scope, measures and staged validation. This is a target contract, not a claim of measured endurance or deployed enforcement.

## Product topology correction (target contract)

The gateway observes traffic crossing an explicitly commissioned WAN and protected wired LAN or wireless AP. Its signing and boot procedures bind capture to the protected bridge. A dedicated passive sensor can run independently. Pilot acceptance includes both wired and AP clients, withdrawal on path loss and the I0–I3 audit trail. The planned pilot addition is an AP-capable USB Wi-Fi adapter. Physical acceptance is pending. [Gateway procedure](docs/hil-runbooks/gateway-transit.md) · [Issue #511](https://github.com/01rabbit/Azazel-Nexus/issues/511)


Azazel-Edge is the core decision and enforcement node. Every Nexus contains an embedded tactical knowledge cache, so it is a complete field node rather than a dependent controller. AZ-04 Azazel-Knowledge extends retained context when present and adds no authority the node did not already have. Deception (the embedded Deception Lite and the external AZ-06 module) was removed on 2026-12-02 and is outside First Light. The post-first-light standalone target is Edge + M.I.O. (including admitted on-premises AI) + Knowledge Lite + newly designed Deception Lite; external full nodes are optional extensions. This is a target contract, not a current capability. See [ADR-0015](docs/adr/0015-after-first-light-linked-loop.md) and the [Temporal Advantage execution handoff](docs/temporal-advantage-handoff.md). The objective is to slow the adversary, accelerate correct defender response, and preserve legitimate service; prefer simpler containment when more effective.

The planned [Operational Sustainment Console (#523)](https://github.com/01rabbit/Azazel-Nexus/issues/523) replaces the demo-oriented presentation with a field operator workflow, retaining existing safety boundaries. It is a design target, not a deployed UI.

## Current focus: first light

Development is narrowed to one goal: run the integrated loop I0–I3 (install →
commissioning → activation → observe-only Edge Core → intake → explanation →
status and UI → audit) once, on the owner-ratified 8 GiB pilot machine, using
only the product's own procedure. It is a plan, not a result; see
[first light](docs/first-light.md) and
[#478](https://github.com/01rabbit/Azazel-Nexus/issues/478). Issues that this
goal does not need are closed with the `deferred-after-first-light` label.

## Where the product stands

Each row says what exists **today**, in this repository's own vocabulary. The
words are fixed: *target contract* (intended behavior, no release evidence),
*implemented* (code and focused tests exist), *verified* (a declared evidence
gate has passed), *supported* (documented release, security posture and
operational evidence exist). See the
[support matrix](docs/support-matrix.md) §7.

| Capability | State today |
| --- | --- |
| **Edge Core verification and activation** | software implementation complete; hardware-unverified. The package check, the generation, the audit chain and the activation controller with its privilege boundary are implemented and tested; no claim about what systemd enforces has been evidenced ([hardware gates](docs/hardware-gates.md)) |
| **Knowledge Lite** | functional: a correct bundle is imported offline by an operator and its claims served read-only. Not a release, and not a statement about this node's cryptographic implementation ([the consumer](docs/knowledge-lite-consumer.md)) |
| **Integrated Edge loop** | I0–I3 implemented: the shipped Edge Core is observe-only, its alerts flow one way into intake, evidence and an incident ledger, are explained locally (a deterministic reference banner; this build has no AI provider) with Knowledge citations when available, shown by `azazel-nexus status` as "Edge would …" and forwarded to the audit chain. The end-to-end stage runs in a Linux container; the run on the pilot machine and the x86_64 Edge package path are pending ([integrated defensive loop](docs/integration-loop.md)) |
| **M.I.O. (Mission Intelligence Operator)** | The model-free `FAST_ASSESS` and deterministic reference path are available in the current mainline. This build has no AI provider: remote inference was removed on 2026-12-02 ([ADR-0014](docs/adr/0014-remove-remote-inference.md)) and the local model path (fetching, import, admission and locald) on 2026-12-03 ([ADR-0016](docs/adr/0016-remove-local-model-path.md)); M.I.O. advice is to be designed anew after first light. This candidate pins the optional shared MIO advice runtime to `0.1.0.dev20261108+gitguidance8` ([pin record](docs/adr/0009-fabric-pin-v0-10-0.md)); the updated candidate still needs its wheelhouse and integration gates. The explainer also stores a model-free deterministic guidance (`content_kind=deterministic_guidance`, `model_calls=0`, built by `azazel_mio.guidance`) beside each explanation record; the incident card and the handoff package show it as advisory material, never as a model output or an executable recommendation. Knowledge Lite uses a local socket. The full-node Context broker was removed on 2026-12-02 ([ADR-0013](docs/adr/0013-remove-knowledge-context.md)); the incident UI still reads full-node facts an older build recorded ([runtime control plane](docs/mio-runtime.md)). M.I.O. output remains advisory and cannot change Edge's deterministic decision. |
| **Platform baseline** | **Debian 13 / amd64**, fixed for v1 ([program plan §15 OF-07](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/nexus-boot-program-plan.md), adopted in [ADR-0002](docs/adr/0002-debian-13-baseline.md)). Nothing has been installed from it: no host, no image, no measurement. Ubuntu, Fedora and the RHEL family are a [future evaluation profile](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/future-platform-profiles.md), not a v1 support target |
| **Installer and HIL preflight** | target-local preflight implemented (`azazel-nexus hil-preflight`), and it refuses a host off the baseline; **8 GiB target evidence pending** ([HIL preflight](docs/hil-preflight.md), [Nexus #115](https://github.com/01rabbit/Azazel-Nexus/issues/115)) |
| **AZ-04 Knowledge** | optional expansion. It extends depth and endurance through explicit contracts and **does not increase the baseline node's authority** ([integrated-node doctrine](docs/nexus-integrated-node.md)) |

**What this does not say.** No measurement of the Core reserve exists on any
memory class, so a Mission Pack is refused at the resource gate
([`HG-05`](docs/hardware-gates.md)). Nothing here has been run on the target
hardware — a generic rugged x86_64 Linux PC at the resource class deployed,
which is what every hardware gate means by the phrase. A green pipeline is
evidence about Python, and a simulated result is never a measured one.

## What runs on a node

The operator CLI, `azazel-nexus`, answers every subcommand with no network:

| subcommand | what it answers |
| --- | --- |
| `setup` | read-only ordered setup guidance, reasons and next commands; `--next` / `--json`; HG-05 stays unmeasured and provider admission blocked |
| `broker` | read-only adapter status (`--json`) and signed-manifest dry-run review; [local assurance scope](docs/integration-broker.md); no admission/disable CLI |
| `inventory` | the read-only hardware and interface list |
| `profile` | measured RAM and the resource envelope it selects |
| `commission` | role assignment, with explicit operator confirmation |
| `commission-review` | read-only signature and assigned-binding review of a protected draft; no import or activation |
| `bootstrap-deployment-preview` | bounded canonical administrator declaration syntax/hash check from stdin; no publication or admission |
| `bootstrap-admission-preview` | bounded canonical prestart admission policy syntax/hash check from stdin; not installed, admitted or authorized |
| `bootstrap-approval-policy-preview` | bounded canonical bootstrap approval policy syntax/digest check from stdin; no installation, enrollment or authorization |
| `bootstrap-deployment-initialize` | interactive first declaration publication, with digest re-entry and separate confirmation; no overwrite or activation |
| `bootstrap-deployment-recover` | interactive completion of an exact retained pending declaration; no repair, reset or activation |
| `bootstrap-selection-initialize` | interactive first per-boot selection publication; digest and operation confirmation; no approval or activation |
| `bootstrap-selection-recover` | complete exact pending selection in the same boot/deployment; no replacement or deadline reset |
| `installed-files-check` | compare selected files, declared-directory membership and v3 leaf links with a separately pinned manifest from stdin (`--manifest-digest sha256:…`); read-only, not dependency closure or admission |
| `installed-files-candidate` | prepare a candidate from explicit sorted installed-file JSON on stdin; optional sorted `--directory` / `--link` arguments add membership / leaf-link records; read-only, requires independent review and pin admission |
| `pack` | offline signed selection inspect/verify/stage/activate/rollback, with dry-run; [Mission Pack lifecycle](docs/mission-pack.md) |
| `status` | everything above, as it currently stands |
| `health` | units and the audit chain |
| `ui-login` | print the read-only UI's current one-use login code (operator group only) |
| `handoff` | `export --incident ID --output-dir DIR` (ID may be `latest`): write one incident's offline expert handoff package (JSON + Japanese Markdown + digest manifest); sensitive identifiers suppressed, nothing uploaded; [handoff package](docs/handoff-package.md) |
| `hil-preflight` | whether the 8 GiB HG-05 campaign may start on this node. It takes **no arguments**, no sample, and reboots or activates nothing |

The privileged half is a **separate distribution**, `azazel-nexus-runtime`
(`runtime/`): daemons that speak Unix domain sockets, identify callers from
the kernel's peer credentials, and take no arbitrary command, unit name, path
or argument. The dependency runs one way — see
[the runtime boundary](docs/runtime-boundary.md).

Installation leaves every operational unit **masked**; the activation
controller is the one unit the preset enables, and it opens no socket and
reaches no interface. Whether systemd enforces that is `HG-01`/`HG-02` and is
open.

## Design commitments

- **Linux-first field appliance.** The target is a generic rugged x86_64 Linux PC with serviceable storage, battery power, touchscreen or external display support, and controllable network interfaces, running the program's platform baseline — **Debian 13 / amd64**, with LUKS2 required and Secure Boot enabled where the machine supports it.
- **Deterministic control plane.** Models may summarize, prioritize, or recommend; only policy-bound deterministic logic can authorize enforcement.
- **Offline-safe default.** Loss of cloud access, a mission module, or an AI service never disables local evidence collection, policy evaluation, audit, or configured containment.
- **Evidence before interpretation.** Raw artifacts, normalized events, decisions, and enforcement results are correlated and retained with provenance.
- **Least disclosure.** External cognition receives only data produced by a mission-specific sanitizer and never gets enforcement credentials or direct control-plane access.
- **Self-contained first.** Knowledge Lite is a normal embedded capability, not an external prerequisite. A full external node expands depth and endurance through explicit contracts and cannot expand the core node's authority.
- **Fabric owns the shared contracts.** Nexus does not define a canonical form for any record that crosses a product boundary; it consumes Azazel-Fabric behind an exact release pin (`v0.10.0`, ADR-0001) as an optional extra, through one boundary module.
- **Capacity is not capability.** RAM selects a resource envelope and nothing more. Capture and enforcement additionally require commissioned interfaces, verified assets, and current trust — evaluated independently and intersected.
- **Roles are confirmed, never inferred.** An interface gets a logical role only through read-only inventory plus explicit operator confirmation against a composite identity, never from an interface name, link state, or default route.
- **Identity has one home.** Permanent MACs, serials, TPM identity and asset IDs live in the encrypted commissioning record and nowhere else — not the terminal, the journal, the audit or a report ([inventory confidentiality](docs/inventory-confidentiality.md)).

## Azazel role model

> **Fabric describes. Knowledge advises. Edge decides and enforces. Nexus integrates released components without creating another decision authority.**

Or, from the operator's side of the console:

> **Edge decides. M.I.O. understands and explains. Knowledge remembers.**

This division is intentional. It keeps the authority to change the field boundary in one deterministic place, while allowing the operator to benefit from richer context and analysis. `CORE`, `LITE`, and `FULL` describe how much capability is currently available; they never describe how much authority anything holds.

## System at a glance

```text
                         Mission operator
                                |
                        Operator UI / console
                                |
     +---------------------------------------------------------+
     | AZAZEL-NEXUS — operational sustainment node            |
     |                                                         |
     |  AZ-01 Edge: Observe -> Evidence -> Core -> Arbiter     |
     |                                   |             |       |
     |                            M.I.O. cognition    Enforce  |
     |                              model-free now    target   |
     |                     Knowledge Lite                      |
     +-----------------------+--------------------+------------+
                             |                    |
                    optional mission links   protected boundary
                             |                    |
                  AZ-04 Azazel-Knowledge     WAN / LAN / Wi-Fi
```

## Documents

**Start here**

- [System architecture](docs/architecture.md) — components, data paths, trust boundaries, and interface contracts.
- [Integrated-node doctrine](docs/nexus-integrated-node.md) — the self-contained Nexus baseline, embedded Lite services, and external expansion model.
- [The integrated defensive loop](docs/integration-loop.md) — how Edge's findings reach evidence, explanation, operator status and audit without moving any authority.
- [Capability model](docs/capability-model.md) — why effective capability is the intersection of resource, topology, verified assets, and trust/health.

**What the node does on a host**

- [Signed offline Mission Packs](docs/mission-pack.md) — installed asset selection, admission, atomic activation and rollback.
- [Commissioning and activation](docs/commissioning.md) — composite interface identity, operator-confirmed roles, verified generations, and the management failsafe.
- [User-prepared Debian Live install notes](docs/debian-live-install.md) — current package/entrypoint prerequisites, host paths, persistence considerations, and the unverified service-composition limit.
- [HIL preflight](docs/hil-preflight.md) — one command on the target that answers whether the 8 GiB campaign may begin, and what it refuses to print.
- [Inventory confidentiality](docs/inventory-confidentiality.md) — what is collected, where it is kept, and what may leave.
- [Read-only NOC observation](docs/noc-observation.md) — `az-nexus-noc`: uplink, DNS, DHCP, routes, interfaces and counters with their evidence; passive, netlink and files only.
- [Runtime boundary](docs/runtime-boundary.md) · [Operational design](docs/operations.md) · [Recovery](docs/recovery.md).

**Cognition**

- [M.I.O. dual cognition doctrine](docs/mio-dual-cognition.md) · [M.I.O. runtime control plane](docs/mio-runtime.md) · [the sanitizer](docs/mio-sanitizer.md). Remote inference was removed ([ADR-0014](docs/adr/0014-remove-remote-inference.md)). [M.I.O. advice and the loop protocol](docs/mio-advice.md) (ADR-0030, proposed; implemented, not verified).

**Evidence and gates**

- [Hardware gates](docs/hardware-gates.md) — the claims that need a real host, and which of them are open.
- [Deployment candidates](docs/deployment-candidates.md) — what a target machine has to be, and the one owner-ratified pilot entry (a device under test, not a tested machine).
- [Core reserve measurement](docs/core-reserve-measurement.md) — the procedure that would close `HG-05`, and the shape the result has to take.
- [ADR-0003: the Arm software-verification profile](docs/adr/0003-arm-software-verification-profile.md) — amd64 stays the deployment baseline; what an Arm VM run is evidence of, and what it is not.
- [ADR-0006: tested tuples, Fabric and Arm](docs/adr/0006-tested-tuple-fabric-and-arm-lab.md) — the admitted CPU comes from the baseline profile; Nexus ↔ Fabric `TestedCompatibilityTuple` field mapping; an Arm tuple is lab-only and never admits.
- [Integration evidence](docs/integration-evidence.md) · [Edge package verification](docs/edge-package-verification.md) · [degradation matrix](docs/degradation-matrix.md).
- [実機受入手順](docs/hardware-acceptance.md) — VM・コンテナで確かめた範囲と実機でしか確かめられない範囲を分け、amd64 実機と Arm VM の受入手順・合格条件・記録の形をまとめたもの（VM の結果は hardware evidence にしない）。

**Contracts and release**

- [契約表](docs/contract-table.md) — Nexus と Edge・Fabric・Knowledge・UI・M.I.O. の間の契約を、形式・認証・失敗時の挙動・実装・試験・CPU 間の確認で一覧にしたもの。
- [ADR-0013](docs/adr/0013-remove-knowledge-context.md) — Knowledge Context の full-node 利用側・broker・clock lab を削除した記録。
- [Contract ownership](docs/contract-ownership.md) · [Implementation specification](docs/IMPLEMENTATION_SPEC.md) · [Support matrix](docs/support-matrix.md) · [Update channel](docs/update-channel.md) · [Inheritance ledger](docs/inheritance-ledger.md).

**Plan**

- [First light](docs/first-light.md) — the current goal: I0–I3 on the 8 GiB pilot machine, its stages, stop rules and acceptance checks. It describes what is intended, not what exists; this page's table is what exists.
- [オーナー判断の一覧](docs/owner-decisions.md) — #355〜#382 の PR が残したオーナー判断を、既定値・選択肢・影響・優先度で表にしたもの。

**Project**

- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).

- [Optional SOC read layout](docs/soc-dashboard.md): retained coverage, incident selection and verification limits.
