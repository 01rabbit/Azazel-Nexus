# Support Matrix

Status: **target contract**. Azazel-Nexus has never produced a release. This
document states what a Nexus release will have to declare support for, and
marks — explicitly, in §7 — every place where the program's documents are
silent and nothing may be filled in by inference.

Nothing below may be cited as evidence that any platform, distribution,
runtime, or machine has been tested. None has.

Related: [Capability model](capability-model.md) ·
[Contract ownership](contract-ownership.md) ·
[Commissioning and activation](commissioning.md) ·
[Update channel](update-channel.md) · [Recovery](recovery.md) ·
[Program plan](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/nexus-boot-program-plan.md)
§5 R2/R3, §8 ·
[R0 baseline](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/nexus-boot-r0-baseline.md)

## 1. Nothing is supported

*supported* has a fixed meaning in this series: "documented release, security/
support posture, and operational evidence exist for the declared environment"
([status vocabulary](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/third-party-development-handoff.md)
§7). Azazel-Nexus has no release, no operational evidence, and — as §3 records
— no fully declared environment. It therefore supports nothing, and no
configuration of it may be described as supported or operationally certified.

The R0 exit criteria require that "Nexus and Boot publish their own security
policy, support matrix, license, update channel, and recovery procedure before
a release is called supported". Publishing this document satisfies one of those
five items. It does not move Nexus toward *supported*, because publishing a
matrix and having evidence for its rows are different things.

## 2. The hardware compatibility list is empty

> **There is no supported rugged PC. There is no tested rugged PC. There is no
> machine on which Azazel-Nexus has ever been installed, commissioned, or
> activated.**

The table in §6 has no rows, and that is its correct content. An entry cannot
be produced by reading a specification sheet: every field of a qualified entry
(§5) is a measurement or an artifact, and the program treats a broad
compatibility claim as descriptive only — "a version range is a descriptive
compatibility claim and MUST NOT authorize activation"
([contract ownership](contract-ownership.md) §4.1). Field releases admit
artifacts against a **deny-by-default set of exact tested tuples**, so a
hardware family name would authorize nothing even if it were written down.

Adding a row requires owner ratification recorded against the program plan and
a linked hardware-in-the-loop evidence record. Neither exists.

## 3. Declared platform envelope

These constrain what may eventually be qualified. None of them is itself a
qualification, and a machine satisfying all of them is still untested.

| Boundary | Value | Source |
| --- | --- | --- |
| Product and deployment | `AZ-07` Azazel-Nexus Gateway — persistent, self-contained installation on a generic rugged x86_64 Linux PC | R0 baseline, product definitions |
| Architecture | `x86_64`; other values are rejected by product admission | [contract ownership](contract-ownership.md) §4.1 |
| Init and service model | systemd; the packaging target is "x86_64 systemd deployment" | program plan §5 R3 |
| Reference OS | **Debian 13 / amd64**, installed from a signed netinst or a verified offline install bundle, with `main` plus `non-free-firmware`. systemd, nftables, `tc`, cgroup v2, TPM 2.0 tools and LUKS2 come from it. Updates are signed bundles against a pinned apt snapshot; there is no automatic update | [program plan §15 OF-07](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/nexus-boot-program-plan.md), adopted in [ADR-0002](adr/0002-debian-13-baseline.md) |
| Console | a headless console MUST be supported; a touchscreen is an optional presentation device | [IMPLEMENTATION_SPEC](IMPLEMENTATION_SPEC.md) §2 |
| Platform security assumption | UEFI, with **Secure Boot enabled by default** on machines that support it (program plan §15 OF-03). **LUKS2 is required**; a TPM2 key protector is optional and a recovery passphrase is required. A host that cannot provide LUKS2 stores no raw identity, is refused for hardware-in-the-loop measurement and for operational deployment, and may be used for diagnostics only | [program plan §15 OF-07](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/nexus-boot-program-plan.md); [IMPLEMENTATION_SPEC](IMPLEMENTATION_SPEC.md) §12 |
| Language and runtime | CPython **≥ 3.11**, both distributions. A **software support baseline**, not a hardware qualification — see §3.3 | owner decision, 2026-09-21 ([#67](https://github.com/01rabbit/Azazel-Nexus/issues/67)) |
| Capability rule | `resource profile ∩ topology profile ∩ verified asset set ∩ current trust/health state`; RAM alone enables nothing | [capability model](capability-model.md) §1 |

Nothing in this table says any particular machine, distribution, or kernel
satisfies it. **The baseline row is cited, not restated**: the frame is fixed
once in the program plan, and a second statement of it here would be a copy
with nothing to keep it honest.

### 3.1 Resource classes

The resource profile is selected from usable RAM in MiB after firmware
reservation. The boundaries are `7168`, `15360`, and `31744` MiB, each the
nominal size it admits minus a 1024 MiB firmware-reservation allowance. They
are owned by [capability model](capability-model.md) §2, which holds the
derivation, the measured case behind it, and the residual risk that a host
reserving more than the allowance still selects one envelope low. They are
inherited from program plan §5 R2 and **must not be restated with different
numbers anywhere**.

Performance and retention targets are recorded separately for the **8, 16, 32,
and 64 GB classes** (program plan §8; [capability model](capability-model.md)
§2). These are measurement classes, not selector outputs: a 64 GB host selects
`standard`, and there is no `extended` tier. **No measurement exists for any
class.** The quantitative objectives those classes will be measured against —
Core ready within 120 seconds after encrypted-volume unlock, source/interface
failure visible within 10 seconds, and the rest — are stated in program plan
§8 as initial targets. Nexus has measured none of them.

Companion hardware is described per envelope in [field operations](operations.md)
§1 and [integrated-node doctrine](nexus-integrated-node.md). Those figures
describe a hardware class; they are not a support claim, and meeting them
remains subject to the measured Core reserve, which for Nexus is **unmeasured**.

### 3.2 Topology is not part of the resource class

A support row will never be "this machine is supported" on its own. Capture,
enforcement, Deception Lite, module links, and remote cognition each have a
topology precondition that commissioning establishes per deployment
([capability model](capability-model.md) §3). A qualified machine with an
uncommissionable interface layout is observe-only, and that is the correct
outcome rather than a compatibility defect.

### 3.3 Software support baseline, which is not a hardware qualification

**CPython 3.11 or newer**, for `azazel-nexus` and `azazel-nexus-runtime`
alike. Declared 2026-09-21 by owner decision; before that this row read
*undeclared* in §7, and it was moved here rather than guessed.

This is a **software support baseline** and deliberately not one of the
`hardware-unverified` gates in [hardware gates](hardware-gates.md). The two
say different kinds of thing:

| | what it means | how it stops being open |
| --- | --- | --- |
| software support baseline | a capability the interpreter must have for this code to be correct at all | stated, then enforced by the installer and CI |
| `hardware-unverified` gate | a claim about behaviour on a machine that nothing has run on | by running it on that machine |

A baseline is **checkable here and now** — the installer refuses below it and
CI runs it — while a gate is not. Recording the interpreter floor among the
hardware gates would have put something already settled into a register of
things that are not, which is the confusion the register exists to prevent.

**Why 3.11 and not 3.10.** `tomllib` enters the standard library at 3.11, and
`tomllib` is the canonical reader for the `anchors.toml` a Knowledge Lite
bundle is verified against ([#67](https://github.com/01rabbit/Azazel-Nexus/issues/67)).
Shipping a hand-written partial TOML parser to read the **trust anchor of a
signed artifact** would trade a dependency for an attack surface, which is not
a trade this product makes. This is not an external runtime dependency: it is
a standard-library capability Nexus requires, stated plainly.

**3.10 is a refusal, not a degraded mode.** `packaging/install.sh` checks the
interpreter before it writes anything and exits non-zero with the reason.
There is no fallback parser, no partial install, and no path by which a node
comes up on 3.10 and discovers the problem later, at the moment it is asked to
verify something.

Nothing here says any interpreter, distribution or machine has been tested.
§1 still holds: Nexus supports nothing.

### 3.4 A specification sheet screens; it does not qualify

The machine fielded will not always be the machine tested. A published
specification -- a vendor datasheet, a catalogue entry, a tender response -- is
the cheapest way to ask whether a candidate is worth testing at all, and this
document allows it for exactly that:

| | what it can do | what it cannot do |
| --- | --- | --- |
| published specification | **disqualify** a candidate: wrong architecture, below the resource floor of §3.1, unable to provide LUKS2, not UEFI | establish that any row of §3 holds on the machine in hand |
| per-machine acceptance | establish that the machine behaves as §3 requires | be skipped because the specification already said so |

A specification states what its publisher intends a configuration to be. It is
not an observation of the unit on the bench, and the gap is widest exactly
where it matters: §8 holds that qualification is **per system and per firmware
version**, and no specification sheet states the firmware version of the
machine in hand. For a second-hand, refurbished or end-of-life unit the
published configuration and the delivered one routinely differ -- memory
replaced, an adapter substituted for another of the same family, firmware
several releases behind.

The three gates that must be run per machine ([hardware gates](hardware-gates.md),
*What carries to another machine, and what does not*) are the three a
specification is silent about: whether a driver holds an interface silent,
whether a driver reports a permanent address, and what a firmware measures
into its PCRs. A specification that named all three would still be its
publisher's claim rather than a measurement.

So a screening result may be recorded against a candidate, and it may close
the question in the negative. It may never appear in an evidence column, and
it is never a reason to call a machine `supported`. §1 still holds, and
[deployment candidates](deployment-candidates.md) §4 forbids the claim
directly.

## 4. Azazel-Fabric pin discipline

Azazel-Fabric owns every record that crosses a product boundary. Nexus MUST
consume it behind an **exact release pin** — a git tag, never a branch and
never a development commit — and MUST NOT fork a Fabric model into a
Nexus-local copy
([contract ownership](contract-ownership.md) §1).

| Fact | State |
| --- | --- |
| Nexus's Fabric pin | **`v0.10.0`, as the optional `fabric` extra** ([ADR-0001](adr/0001-fabric-pin.md)). An exact tag, never a branch or a development commit. It satisfies the R0 baseline's "explicit, tested Fabric pin before an implementation release" for the pin itself; the *tested* half is one mapping, not §3 as a whole |
| Which tag the other products pin | **not restated here.** Azazel-Fabric's [release compatibility](https://github.com/01rabbit/Azazel-Fabric/blob/main/docs/release-compatibility.md) carries the consumer pin table, and a test in that repository keeps it agreeing with the repository's own README. A copy in this document would be a second statement of somebody else's record, free to drift — and it did: this row previously named a tag that four of the five consumers had moved off |
| Program-wide locked baseline | **not reached.** No cross-repository conformance run is linked from the program plan, and the products do not agree on one tag |
| `provisioning_contracts`, `mio_contracts` | **released, unadopted.** Both exist from `v0.9.0rc1`; see [contract ownership](contract-ownership.md) §2. Existing is not the same as mapped, so §3.3 and §3.4 still classify every record in them as a target, and Nexus MUST NOT adopt a pin for them without a conformance attestation |
| Conformance attestation | **none.** Every record mapping in [contract ownership](contract-ownership.md) §3 is a design assertion awaiting attestation, not verified evidence |

A release will additionally pin each integrated product — the Edge package, any
Knowledge Lite bundle, any Deception package, and any model — by exact version
and digest, with the SBOM references program plan §4 rule 6 requires. The
product versions observed on `main` during the R0 audit (Edge: no single
product package version; Knowledge `0.1.0`; Deception `0.2.0.dev0`) are
observations of source trees, not a supported combination.

## 4.1 How a status claim carries its evidence

`azazel_nexus.status` is where a claim's strength stops being a matter of
phrasing. Every claim is one of four states, and the state a claim may reach
is decided by what backs it, at construction — not by a checker that runs over
finished claims, because a malformed claim that exists until something
validates it is one that gets rendered, logged and read in between.

| State | What it requires | Example |
| --- | --- | --- |
| `verified` | Re-derivable **here and now**, from this repository's manifest or a distribution installed in this environment. Available only for a subject in this repository | which Fabric tag `pyproject.toml` pins |
| `observed` | Somebody looked, once: the revision they looked at, where, and when. A branch name is not a revision — `main` is a subscription to one | "at `v0.9.0rc3`, Fabric shipped *X*", dated |
| `unknown` | Nothing was established, plus the reason | which tag each other product pins |
| `unavailable` | The source could not be consulted, plus the reason | Fabric is not installed in this environment |

Each claim carries `evidence_kind`, `source_ref`, `observed_at` and
`verification_state`, and either names its evidence or says why it has none —
never both, never neither.

**A claim about another repository can never be `verified`.** Not "should not
be": the constructor refuses it. Three stale claims produced this rule and all
three failed identically — a statement about a repository Nexus cannot read,
written in the grammar of a fact, which nothing here could afterwards tell
from one:

- this document's own Fabric-facts table restated four other products' pins,
  and four of the five had moved by the time anyone read it;
- [contract ownership](contract-ownership.md) §2 asserted for months that two
  Fabric modules did not exist, after they did;
- `fabric_boundary.py` ranked one Fabric candidate against the rest, and a
  later Fabric release falsified it silently.

The sharpest case was not the unverifiable one. Six documents here denied two
of Fabric's contract families outright, while **the Fabric tag this repository
pins shipped both** — installed, importable, and never asked.
`tests/unit/test_status_claims.py` now asks, enumerating the families from the
installed Fabric rather than from a list kept here, so one published later is
covered the moment the pin moves to it. Which two they were, and what each
document said, is recorded there rather than restated here: a scan cannot tell
a claim from its own retraction, and this paragraph would be the first thing
it flagged.

**The whole check runs offline.** ADR-0001 requires CORE to be useful with no
cloud connectivity, and a status check that reached out would answer
differently — and worse — on exactly the node that most needs it. The test for
this breaks sockets rather than watching them, and raises something derived
from `BaseException`: the first version raised `AssertionError` and a check
that reached out behind `except Exception` swallowed it, leaving the test green
over the behaviour it forbids.

## 5. The shape of a qualified entry

An entry may be added only when **every** field below is present and evidenced.
A partial entry is not a provisional qualification; it is not an entry.

[Inventory confidentiality](inventory-confidentiality.md) governs every field
below. Composite identity is collected and verified **only in the encrypted
commissioning record**; the matrix, repository, issue, audit and evidence bundle
must not reproduce raw MACs, serials, asset numbers, detailed NIC/kernel
inventory or other raw identities. An outward entry identifies the DUT only by
an operator-approved anonymous host ID and, when correlation is necessary,
TPM/commissioning-secret-bound HMAC fingerprints. A bare hash is not a substitute.
Use protected references and sanitised class facts for the requirements below;
the detailed source never becomes a public matrix row or a raw bundle attachment.
See [HIL evidence records](hil-evidence-records.md) for the protected-source and
export boundary. This changes no qualification requirement and adds no entry.

### 5.1 Composite identity

Within that protected record, the machine and its relevant devices are
identified by composite identity — the same discipline [commissioning](commissioning.md) §3 requires for interfaces —
never by a marketing model name alone and never by a MAC address alone:

- system vendor, product name, family, and firmware-reported SKU;
- firmware vendor, version, and release date; TPM presence and version;
- CPU model and the CPU feature set relied on;
- usable RAM in MiB **after firmware reservation**, the measured firmware
  reservation itself, and the resource profile it selects;
- storage controller and device identities, and the encrypted-volume layout;
- each network interface by bus path, permanent MAC obtained from the adapter,
  vendor/device identity, serial where exposed, driver and firmware version,
  and wireless PHY identity where applicable;
- the operator-recorded physical label for each externally visible port.

A machine whose firmware version differs is a **different** entry until tested.

### 5.2 Software identity

- the exact OS distribution, release, and kernel series tested, recorded as the
  `os_abi` field of the tested compatibility tuple
  ([contract ownership](contract-ownership.md) §4.1);
- the exact Fabric pin, and the component, adapter, renderer, and toolchain
  digests the tuple names;
- the security epoch and the maximum rollback version the entry admits;
- the deployment-overlay schema version.

### 5.3 Observed result

- the resource profile selected, and the capability the four-dimension
  intersection actually produced on this machine — including which capabilities
  were **unavailable** and why;
- a protected reference to the interface inventory as observed, and a
  sanitised summary of which logical roles were commissionable;
- the observation interface's transmit count across link flap, suspend/resume,
  and driver reload — the required value is **zero**
  ([commissioning](commissioning.md) §5);
- measured values for the program §8 objectives at this machine's resource
  class;
- the recovery and rollback drills of [recovery](recovery.md) §6, executed on
  this machine by an operator who did not build it.

### 5.4 Evidence link

- a link to the sanitised hardware-in-the-loop report and attested bundle
  referencing the protected evidence, never an attachment of raw inventory;
- the date of the test and the exact artifact versions tested;
- who performed it, and the independent confirmation the program requires;
- the owner ratification record in which the entry was accepted;
- the conditions under which the entry expires — a firmware update, a driver
  change, or a hardware revision each invalidate it.

## 6. Qualified hardware

*(empty)*

| System | Firmware | OS / kernel | Resource class | Capability observed | Evidence |
| --- | --- | --- | --- | --- | --- |
| — | — | — | — | — | — |

No rows. See §2.

The machine chosen for the first 8 GiB campaign is recorded in
[deployment candidates](deployment-candidates.md) §1 as an `8 GiB pilot target`
and not here. A pilot target is a device under test. It enters this table only
when a hardware gate has passed on it with a linked record, and only as the
exact entry that was tested (§5).

## 7. Undeclared — do not fill these in by inference

Each row below is something a support matrix would normally state and that
**no document in this program declares**. They are recorded as undeclared
rather than guessed, and each is resolved by an owner decision or a
measurement, not by a contributor choosing a plausible value.

| Undeclared | What is actually written | How it gets declared |
| --- | --- | --- |
| Kernel series | Bounded, not declared: whatever Debian 13 ships. No series, minimum or maximum is stated, and a point release changes it without changing the baseline | as the `os_abi` of the first tested compatibility tuple |
| Minimum versions of systemd, nftables, `tc`, cgroup v2 tooling, TPM 2.0 tooling, LUKS2 | The components are named; no version floor is stated anywhere | with the first tested tuple |
| Required CPU feature set | The tuple carries `cpu_features` ([contract ownership](contract-ownership.md) §4.1); no values are declared. Local model admission was expected to constrain them and was removed ([ADR-0016](adr/0016-remove-local-model-path.md)) | with the first tested tuple, or with a provider admission if one returns |
| Measured Core reserve | Explicitly **unmeasured** for Nexus ([capability model](capability-model.md) §2) | by measurement on real hardware |
| Supported NIC, capture, and storage device families | Nothing. Commissioning identifies interfaces by composite identity; no device family is declared compatible | per qualified entry, §5.1 |
| Security epoch values and `max_rollback_version` policy | The fields exist in the tested tuple; no values or numbering scheme are declared | with the release-admission policy ([update channel](update-channel.md) §3) |
| Support window, release cadence, and end-of-support policy | None. Program releases are "capability gates rather than calendar commitments" (program plan §5), so no window exists to declare | by owner decision, if a release ever makes one meaningful |
| Which Edge x86_64 package is admissible | Edge has "no single product package version" (R0 baseline), and Nexus requires that an admitted Edge package declare a single authoritative decision and enforcement boundary ([IMPLEMENTATION_SPEC](IMPLEMENTATION_SPEC.md) §1) | by Azazel-Edge, then by a tested tuple here |

## 8. What this document does not establish

- That Azazel-Nexus installs, commissions, activates, or runs on anything.
- That any distribution, kernel, or runtime has been tested with it.
- That any rugged PC is compatible, or that a class of machines can be
  qualified together. Until evidence says otherwise, qualification is per
  system **and** per firmware version.
- That the §8 program objectives are achievable on rugged-PC hardware. None has
  been measured.
