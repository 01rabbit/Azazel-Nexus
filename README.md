# Azazel-Nexus

**Azazel-Nexus** is the architecture and implementation space for a field-deployable Azazel system: a rugged Linux PC that can observe a network boundary, make deterministic defensive decisions locally, enforce approved actions, and explain what it did.

The system is designed around a simple operational rule:

> The field node remains safe and useful when disconnected.

Azazel-Edge is the core decision and enforcement node. Every Nexus contains an embedded tactical knowledge cache and an embedded decoy runtime, so it is a complete field node rather than a dependent controller. AZ-04 Azazel-Knowledge and AZ-06 Azazel-Deception extend retained context and engagement capacity when present, and neither adds authority the node did not already have.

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
| **Deception Lite** | **loopback-only.** The lifecycle and a functional layer bound to a private Unix socket are implemented. External reachability, redirection and field engagement are **not demonstrated** ([Deception Lite](docs/deception-lite.md)) |
| **Integrated Edge loop** | I0–I3 implemented: the shipped Edge Core is observe-only, its alerts flow one way into intake, evidence and an incident ledger, are explained locally (a deterministic reference banner until a model is admitted) with Knowledge citations when available, shown by `azazel-nexus status` as "Edge would …" and forwarded to the audit chain. The end-to-end stage runs in a Linux container; the VM run and the x86_64 Edge package path are pending, and the redirect to a decoy (I4) waits for Edge ([integrated defensive loop](docs/integration-loop.md)) |
| **M.I.O. (Mission Intelligence Operator)** | The model-free `FAST_ASSESS` and deterministic reference path are available in the current mainline; local or remote model execution remains separately gated by commissioning, admission and hardware evidence. This candidate pins the optional shared MIO advice runtime to `0.1.0.dev20261108+gitguidance8` ([pin record](docs/adr/0009-fabric-pin-v0-10-0.md)); the updated candidate still needs its wheelhouse and integration gates. The explainer also stores a model-free deterministic guidance (`content_kind=deterministic_guidance`, `model_calls=0`, built by `azazel_mio.guidance`) beside each explanation record; the incident card and the handoff package show it as advisory material, never as a model output or an executable recommendation. Knowledge Lite uses a local socket. The optional full-node Context broker is in main, disabled by default, and lacks production commissioning and peer-egress configuration. The incident UI distinguishes full-node advisory status and freshness from Knowledge Lite ([runtime control plane](docs/mio-runtime.md), [Context consumer status](docs/knowledge-context-consumer.md)). M.I.O. output remains advisory and cannot change Edge's deterministic decision. Optional generation-budget receipts distinguish selected inputs, unverified legacy results and provider cleanup status; production generation admission remains closed ([generation boundary](docs/mio-generation-admission-boundary.md)). |
| **Platform baseline** | **Debian 13 / amd64**, fixed for v1 ([program plan §15 OF-07](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/nexus-boot-program-plan.md), adopted in [ADR-0002](docs/adr/0002-debian-13-baseline.md)). Nothing has been installed from it: no host, no image, no measurement. Ubuntu, Fedora and the RHEL family are a [future evaluation profile](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/future-platform-profiles.md), not a v1 support target |
| **Installer and HIL preflight** | target-local preflight implemented (`azazel-nexus hil-preflight`), and it refuses a host off the baseline; **8 GiB target evidence pending** ([HIL preflight](docs/hil-preflight.md), [Nexus #115](https://github.com/01rabbit/Azazel-Nexus/issues/115)) |
| **AZ-04 Knowledge / AZ-06 Deception** | optional expansion. They extend depth and endurance through explicit contracts and **do not increase the baseline node's authority** ([integrated-node doctrine](docs/nexus-integrated-node.md)) |

**What this does not say.** No measurement of the Core reserve exists on any
memory class, so every local model provider is refused at the resource gate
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
| `model-import-fetched` | root copies a completed fetch into the #95 verifier and promotes it with `MODEL_ID [--acknowledge-license]`; no network or admission |
| `status` | everything above, as it currently stands |
| `health` | units and the audit chain |
| `ui-login` | print the read-only UI's current one-use login code (operator group only) |
| `handoff` | `export --incident ID --output-dir DIR` (ID may be `latest`): write one incident's offline expert handoff package (JSON + Japanese Markdown + digest manifest); sensitive identifiers suppressed, nothing uploaded. Validated advisory binding IDs, withholding reasons and unavailable unknowns after restart remain visible ([generation boundary](docs/mio-generation-admission-boundary.md)); [handoff package](docs/handoff-package.md) |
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
- **Self-contained first.** Knowledge Lite and Deception Lite are normal embedded capabilities, not external prerequisites. Full external nodes expand depth and endurance through explicit contracts and cannot expand the core node's authority.
- **Fabric owns the shared contracts.** Nexus does not define a canonical form for any record that crosses a product boundary; it consumes Azazel-Fabric behind an exact release pin (`v0.10.0`, ADR-0001) as an optional extra, through one boundary module.
- **Capacity is not capability.** RAM selects a resource envelope and nothing more. Capture, enforcement, and Deception additionally require commissioned interfaces, verified assets, and current trust — evaluated independently and intersected.
- **Roles are confirmed, never inferred.** An interface gets a logical role only through read-only inventory plus explicit operator confirmation against a composite identity, never from an interface name, link state, or default route.
- **Identity has one home.** Permanent MACs, serials, TPM identity and asset IDs live in the encrypted commissioning record and nowhere else — not the terminal, the journal, the audit or a report ([inventory confidentiality](docs/inventory-confidentiality.md)).

## Azazel role model

> **Fabric describes. Knowledge advises. Edge decides and enforces. Deception materializes an Edge-approved environment. Nexus integrates released components without creating another decision authority.**

Or, from the operator's side of the console:

> **Edge decides. M.I.O. understands and explains. Knowledge remembers. Deception provides the engagement space.**

This division is intentional. It keeps the authority to change the field boundary in one deterministic place, while allowing the operator to benefit from richer context and analysis. `CORE`, `LITE`, and `FULL` describe how much capability is currently available; they never describe how much authority anything holds.

## System at a glance

```text
                         Mission operator
                                |
                        Touch UI / voice alerts
                                |
     +---------------------------------------------------------+
     | AZAZEL-NEXUS — rugged Linux integrated node            |
     |                                                         |
     |  AZ-01 Edge: Observe -> Evidence -> Core -> Arbiter     |
     |                                   |             |       |
     |                            M.I.O. cognition    Enforce  |
     |                              local / remote    tc/nft   |
     |              Knowledge Lite / Deception Lite            |
     +-----------------------+--------------------+------------+
                             |                    |
                    optional mission links   protected boundary
                             |                    |
             +---------------+---+          WAN / LAN / Wi-Fi
             |                   |
   AZ-04 Azazel-Knowledge   AZ-06 Azazel-Deception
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

- [M.I.O. dual cognition doctrine](docs/mio-dual-cognition.md) · [M.I.O. runtime control plane](docs/mio-runtime.md) · [the sanitizer](docs/mio-sanitizer.md) · [remote inference](docs/remote-inference.md) · [remote commissioning](docs/remote-commissioning.md).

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
- [Knowledge Context consumer candidate](docs/knowledge-context-consumer.md) — Fabric の独立意味契約と Nexus の任意署名 envelope の Draft 状態、未接続条件を記録する。
- [Contract ownership](docs/contract-ownership.md) · [Implementation specification](docs/IMPLEMENTATION_SPEC.md) · [Support matrix](docs/support-matrix.md) · [Update channel](docs/update-channel.md) · [Inheritance ledger](docs/inheritance-ledger.md).

**Plan**

- [First light](docs/first-light.md) — the current goal: I0–I3 on the 8 GiB pilot machine, its stages, stop rules and acceptance checks.
- [Implementation roadmap](docs/roadmap.md) — the staged delivery plan. It describes what is intended, not what exists; this page's table is what exists.
- [Redirect to Deception Lite: the Nexus-side prerequisites](docs/deception-redirect-prerequisites.md) — design proposal for I4 (#196): enforcement, the decision key and a reachable decoy; awaiting owner decisions.
- [オーナー判断の一覧](docs/owner-decisions.md) — #355〜#382 の PR が残したオーナー判断を、既定値・選択肢・影響・優先度で表にしたもの。
- [ゴールの最終報告](docs/goal-final-report.md) — Arm・共通中核・UI・Knowledge 連携のゴール（#355〜#383）で守った設計原則、成果物の所在、コンテナでの検証結果、レビューで直した問題、実機・Arm VM で未実行のものをまとめたもの。
- [Live issue map and evidence status](docs/issue-map.md) — current open-issue classifications, main CI evidence, and hardware boundary.

**Project**

- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).

- [Optional SOC read layout](docs/soc-dashboard.md): retained coverage, incident selection and verification limits.
