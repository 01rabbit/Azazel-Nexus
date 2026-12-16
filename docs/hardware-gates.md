# Hardware-unverified gates

**No green CI run satisfies SO-01 or SO-10.** Both are hardware-only; see
[service objective records and field procedures](service-objectives.md) for the
10 cold-boot samples and 3 independent-device capture runs required at R7.

Some claims this repository makes cannot be established by anything CI runs.
A green pipeline on a GitHub runner is evidence about Python, and about
nothing else. This file is the register of what is still owed, so that a
simulated result is never quietly read as a measured one.

The rule the register exists to keep: **a passing test is evidence for what it
executed.** A test that constructs a `systemctl` argument vector is evidence
that the argument vector is right. It is not evidence that systemd masked
anything, that a unit refused to start, that an observation interface emitted
zero frames, or that the node booted inside a time budget.

The [campaign](hil-campaign.md) fixes ownership and execution order;
[HIL evidence records](hil-evidence-records.md) separates field records from CI.
The [hardware acceptance procedure](hardware-acceptance.md) (Japanese) lists
what the VM and container runs did and did not cover, and the acceptance steps
left for the target hardware and the Arm VM.
No gate state changes in this preparation.

Every gate names four things: what is claimed, what CI actually executed, why
that is not the claim, and what would settle it.

## What "the target hardware" means here

Every gate below says a claim would be settled on *the target hardware*. For
Nexus that is **a generic rugged x86_64 Linux PC, at the resource class
actually deployed** — not a named model, and not any particular vendor's box.
The gates are per class, not per machine: what settles a class is a run on a
host of that class, and a run on one class says nothing about another
([`inheritance-ledger.md`](inheritance-ledger.md) §1 holds the product
boundary).

**Constrained and Raspberry-Pi-class devices are Azazel-Edge's proving
ground, not Nexus's target.** A result from one of them, or from a developer's
laptop or workstation, may be useful while building the harness. It is **not**
evidence for any gate here, and in particular it is never evidence for a
provider admission: the reserve it would measure is a different machine's.
Recording such a run as a gate result would be the exact substitution this
register exists to prevent — a simulated result read as a measured one, with
the extra hazard that it looks like hardware.

All HIL record kinds and their campaign run envelopes apply the
[virtualization negative filter](hil-evidence-records.md#tools-and-trust).
Observed virtualization (including VMware, Apple Virtualization, KVM or a
container), missing observations and unknown signals cause refusal even with
a valid operator signature. A clear filter is no physical attestation and
closes no gate. Lab schemas and lab-domain signatures are refused by production
readers; VM results remain development references only.

| Gate | Claim | State |
| --- | --- | --- |
| `HG-01` | Operational units are masked after installation and stay masked until activation | `hardware-unverified` |
| `HG-02` | No component other than the activation controller can unmask a unit on a running host | `hardware-unverified` |
| `HG-03` | An observation-role interface transmits zero frames across link flap, resume and driver reload | `hardware-unverified` |
| `HG-04` | An operator can complete commissioning on a real host without hand-editing anything | `hardware-unverified` |
| `HG-05` | The Core reserve is measured for the class, so a workload's memory need can be checked against what is left | `unmeasured` |
| `HG-06` | Retired with Deception (2026-12-02); not reused | `retired` |
| `HG-07` | A real Edge Core package on a real host verifies, answers its health contract and runs | `hardware-unverified` |
| `HG-08` | TPM2 automatically opens the commissioning volume only for the approved measured boot | `hardware-unverified` |

## What carries to another machine, and what does not

The machine fielded will not always be the machine tested, and two statements
in this program have to be held at once. This file says the gates are **per
class, not per machine**. [Support matrix](support-matrix.md) §8 says
qualification is **per system and per firmware version**. Both are right,
because they answer different questions:

- a **gate** asks whether the software behaves as claimed on a host of a
  resource class. What settles it is recorded against the thing it is a
  property of -- a systemd version, a resource class, a driver, a firmware.
- **qualification** asks whether one machine in hand may carry traffic. That
  is answered per system, and the firmware version is part of the answer.

A gate settled on one machine therefore carries to another only as far as the
thing it was recorded against carries. That thing is named by each gate's own
*What would settle it*, below, and this table reads it off rather than
deciding it:

| Gate | Recorded against | A second machine of the same class |
| --- | --- | --- |
| `HG-01` | the image and its systemd version -- the register already says the answer is version-specific | inherits it while the image is unchanged |
| `HG-02` | the image: root-owned unit files and the package-created accounts | inherits it while the image is unchanged |
| `HG-05` | the resource class -- a reserve is accepted for one class at a time | inherits it within its class |
| `HG-07` | the image and the Edge Core package installed on it | inherits it while both are unchanged |
| `HG-03` | **that NIC and that driver** | **does not inherit it** |
| `HG-04` | **that NIC and that driver** -- *"a property of that driver and that NIC"* | **does not inherit it** |
| `HG-08` | **that firmware** -- the comparison is against the measurements that firmware takes | **does not inherit it** |

The split is not a judgement about which gates matter. It follows from what
each gate reads: four read software that the image fixes, and three read
hardware behaviour that the machine fixes.

**This changes no gate's state.** Every row stays exactly as the register
above records it, and a gate that carries is inherited for the class, not for
any machine that has not been commissioned.

**The three that do not carry are the three a specification sheet cannot
answer.** Whether a driver emits a frame on resume, whether it reports
`IFLA_PERM_ADDRESS`, and what a firmware measures into its PCRs are not
published properties. A datasheet can disqualify a candidate and never qualify
one ([support matrix](support-matrix.md) §3.4). A machine that has not run
`HG-03`, `HG-04` and `HG-08` carries no traffic, whatever its specification
says.

## `HG-01` — installation leaves nothing running

**Owner issue:** #115 pilot; #4 campaign parent. **Procedure:** [installation runbook](hil-runbooks/hg-01.md).

**Claimed.** After `packaging/install.sh`, `azazel-commissiond`, `azazel-auditd`
and `azazel-watchdog` are masked and disabled, and no operational network
service has started (`IMPLEMENTATION_SPEC.md` §2.3).

**What CI executed.** `tests/unit/test_packaging.py` reads the installer and
the preset as text: it checks that every governed unit is masked, that nothing
is started, that the single enabled unit is the activation controller, and
that the preset disables the rest. `tests/unit/test_runtime_hardening.py`
checks the unit files against the declaration they are generated from, by
value rather than by the presence of a word: the account each runs as, its
allowed address families, its writable paths against the filesystem layout,
an empty capability bounding set (except the root controller, whose bounding set is exactly `CAP_DAC_READ_SEARCH` with `SupplementaryGroups=azazel-operator` and empty `AmbientCapabilities`), `IPAddressDeny=any`, and the runtime
directory's mode against the socket directory's.

**Why that is not the claim.** The installer was never run. A `systemctl mask`
that fails, a distribution preset that re-enables a unit on the next
`preset-all`, a unit file rejected by a systemd version older than the one
these files were written against, a `RestrictAddressFamilies` the running
systemd silently ignores — none of those are visible to a text scan. What the
checks above establish is that **the distribution does not contradict
itself**, which is a different and smaller claim than that the host enforces
any of it.

**What would settle it.** Install on the target image, then read
`systemctl list-unit-files 'azazel-*'` and `systemctl is-active` for each
governed unit, plus a packet count on every interface across the install.
Record the systemd version with the result; the answer is version-specific.

**What the integration run adds (#43).** `tools/e2e.py` runs `install.sh` for
real against a prefix and checks the directories it creates against the
layout. On a host without a running systemd it reports the service-manager
stage `not_executed`, with the reason, and does not count it as a pass. See
[integration evidence](integration-evidence.md).

## `HG-02` — the privilege boundary on a running host

**Owner issue:** #115 pilot; #4 campaign parent. **Procedure:** [expected-refusal runbook](hil-runbooks/hg-02.md).

**Claimed.** Only `azazel-activated.service` can unmask an operational unit.

**What CI executed.** `tests/unit/test_activation.py` proves the *design*
boundary in one Python process: `unmask_and_enable` refuses a call with no
controller-minted authorization, no `UnitController` subclass overrides the
guarded entry point, and no module in the package other than `activation.py`
references the widening verb or the token.

**Why that is not the claim.** In-process Python cannot withhold a privilege
from code running in the same interpreter as root. The enforcement boundary is
the operating system's: root-owned unit files, a controller that runs as root,
and daemons under their own non-login accounts (`IMPLEMENTATION_SPEC.md` §3).
None of that exists on a CI runner.

**What would settle it.** On the target image, use each package-created daemon
account to attempt `systemctl unmask` against a verified masked target, with
**refusal as the expected outcome**. Read back the mask after each attempt.
The linked runbook specifies noninteractive identity switching, invalid-test
conditions and root-console stop/disable/re-mask recovery if it succeeds.

Since #42 the accounts are separate and declared — `azcommission`, `azaudit`,
`azwatch`, and `root` for the activation controller alone — so the experiment
is now well defined. It has not been run.

**Since the removal of Deception (2026-12-02)** the governed set no longer has
the `azdecoy` account or the two root decoy one-shots. A record captured with
an `azdecoy` attempt no longer conforms; HG-02 is to be captured afresh on the
pilot machine.

## `HG-03` — an observation interface transmits nothing

**Owner issue:** #17 / SO-10, linked by #4. **Procedure:** [SO-10 field exercise](service-objectives.md#so-10-field-exercise--hardware-only), with driver reload added for HG-03.

**Claimed.** Outside the bounded `ASSET_ACQUISITION` state, an interface in an
observation role emits zero frames (`docs/commissioning.md` §5).

**What CI executed.** Nothing. No test in this repository touches an
interface.

**What would settle it.** A span port or a second host counting frames, across
link flap, suspend/resume and a driver reload, with the counter read on the
observing host rather than on the node under test. A frame count reported by
the node that is supposed to be silent is the node grading its own silence.

## `HG-04` — commissioning completes on a real host

**Owner issue:** #115 pilot; #4 campaign parent. **Procedure:** [commissioning runbook](hil-runbooks/hg-04.md).

**Claimed.** `azazel-nexus commission` takes an operator from an installed
node to a commissioning record without hand-editing a file (#29).

**What CI executed.** The wizard, end to end, against captured `sysfs` trees
and a scripted operator: role confirmation, the set confirmation, the
refusals, and the record it writes. Since #38, also the netlink parser,
against a real `RTM_GETLINK` dump and constructed malformed ones.

**Why that is not the claim.** An interface may carry a role only if its
permanent MAC is readable (`docs/commissioning.md` §3: a current or cloned MAC
must never resolve an assignment). Whether a given driver reports one is a
property of that driver and that NIC, and no amount of parsing establishes it.

**Status change at #38.** The route is now implemented: `az-commissiond` reads
`IFLA_PERM_ADDRESS` from an `RTM_GETLINK` dump over netlink, which needs
neither `CAP_NET_ADMIN` nor an internet address family. The gate moves from
`blocked` to open — there is a mechanism now, and it has not been run on the
target hardware.

**One observation, recorded as one observation.** The mechanism was exercised
once, on the container this repository was developed in: of four interfaces,
the virtio NIC reported a permanent address and the loopback and two ifb
devices did not. That is why
`tests/fixtures/netlink/rtm_getlink_dump.bin` contains both cases.

It is evidence that the code talks to a Linux kernel correctly. **It is not
evidence about a rugged PC**, whose NICs are different hardware with different
drivers, and it does not close this gate. One virtualised NIC answering is one
virtualised NIC answering.

**What would settle it.** `az-commissiond` running under its own account on
the target hardware, reporting a permanent address for each NIC that must
carry a role, followed by a commissioning run whose composite identities
survive a reboot that renames the adapters. Record the kernel version with the
result: `IFLA_PERM_ADDRESS` arrived in Linux 5.6, and a driver may omit it at
any version.

## `HG-05` — the Core reserve

**Owner issue:** #115 8 GiB pilot; #4 campaign parent; #100 admission consumer; #68 downstream consumer. **Procedure:** [reserve procedure](core-reserve-measurement.md#5-the-procedure) and [campaign validation](hil-evidence-records.md#tools-and-trust).

**Claimed.** For the 8 GiB class only: a Core reserve of 87 MiB, accepted by
the owner on 2026-12-15.

**Accepted campaign, 8 GiB class (2026-12-15).** The probe ran on the 8 GiB
pilot: three runs under load on distinct boots, bundled and signed by the
owner. The campaign validator returns `attested`, reserve 87 MiB, and the owner
accepted it as the HG-05 result for this class. The records carry a stale build
commit, explained in the signed bundle. Nothing on the node reads the number yet, and no record could be installed where
the resource gate looks: that reader accepts only the single-run schemas
`azazel-nexus/core-reserve/1` to `/4` and refuses the campaign document the
owner accepted. The refusals below therefore still hold on every node, and
closing this needs code that does not exist rather than an operator step --
see the [run record](evidence/hg05-pilot-8gib-2026-12-15.md) §7. See the
[run record](evidence/hg05-pilot-8gib-2026-12-15.md).

The gate was written for local model providers (`docs/mio-runtime.md` §3:
a *"resource envelope sufficient for the declared memory need, **after the
Core reserve**"*). Local model inference was removed
([ADR-0016](adr/0016-remove-local-model-path.md)), so no provider waits on it
now; the Mission Pack's resource gate still does, and so will any provider
the post-first-light design brings back. Deciding it needs a number the node
can read. The 8 GiB class has an accepted one -- 87 MiB, above -- which no
record on any node carries yet; no other class has been measured:

> Whether that class can carry a given workload is decided separately and
> remains subject to the measured Core reserve, which is not yet measured for
> Nexus. An implementation MUST NOT treat the selected profile as evidence
> that a capability fits.
> — `docs/IMPLEMENTATION_SPEC.md` §2.1

That passage was written before the 8 GiB campaign, and what it requires is
unchanged: a selected profile is never evidence that a capability fits, and
the reserve the gate reads has to be a measured one that reached the node.

**What CI executed.** `tests/unit/test_cognition.py` asserts that the
cognition reading's resource reason names this gate in every envelope
including `standard`, and `tests/unit/test_mission_pack.py` that a Pack is
refused when the node carries no reserve record where the gate looks -- which
is every node this build runs on. That is evidence the refusal is deliberate
and reached. It is not a measurement.

Since Nexus#68 the path a measurement would travel is built and driven:
`core_reserve.py` holds the record schema, the validation and the derivation;
`az-core-reserve-probe` is the harness; `tools/e2e.py` drives the three states
(no record, a fixture record, a record shaped like a measurement) end to end.
**None of that is a measurement either** -- it is the machinery a measurement
travels through, and `test_no_measurement_is_committed_anywhere` offers every
JSON file in the distribution to the reader and fails if one is accepted as a
measured record. [The measurement
procedure](core-reserve-measurement.md) is the run this row waits on for each
class that has not had it; the 8 GiB class had it on 2026-12-15.

**Why that is not the claim.** The Core reserve is what the node itself needs
before any optional workload: the arbiter, audit, the lease journal, evidence
capture, the operator plane, and the kernel's own working set under load. It
is measured by running the node, not by reasoning about it. A number chosen
here would be an invented measurement wearing a threshold's clothes — and
because it gates whether a workload is admitted, an optimistic one would admit
work onto a host that then sheds the work the reserve exists to protect.

**What follows while it is open.** Mission Pack verification is refused at
the resource gate, and the cognition reading names this gate in its resource
reason; the node is `CORE ONLY` in any case, since this build has no AI
provider. That is
the required behaviour rather than a defect: the deterministic path continues
unchanged, and M.I.O. says it is unavailable rather than implying a reserve
the node does not hold.

**What would settle it.** The node running on a generic rugged x86_64 Linux
PC -- see *What "the target hardware" means here* above -- under load with
audit, evidence capture and the lease journal active, and the resident set
that configuration needs measured on the class deployed.

The reserve is keyed by the **selected profile**, so one run settles the class
whose profile the host selects and says nothing about another; hosts of
different memory sizes that select the same profile share that one record. The
pilot is 8 GiB, selects `core`, and had that run on 2026-12-15.

That is how the program moves: what runs on the pilot is what a later machine
receives, upgraded from it. A class is measured when there is a machine of it
to measure, not before -- so no run is owed now on a class this program has no
machine for, and a production host, when there is one, is settled on arrival
rather than anticipated here.
[The measurement procedure](core-reserve-measurement.md) §5 is that run, step
by step: which subsystems must be active, under what load, how many runs per
class, and what makes the result admissible.

Until then this row stays `unmeasured`. That is a different word from
`hardware-unverified` on purpose -- the others have a mechanism that has not
been run on the target. **This one now has a mechanism too**, and still no
number: the harness has never been run on target hardware, and running it
here would measure a CI runner. The word stays `unmeasured` because what is
missing is the measurement, not the means of taking it.

## `HG-06` — retired

This gate asked whether the Deception Lite decoy bridge refused to forward to
the protected, management, control-plane and Internet zones. Deception was
removed from this repository on 2026-12-02, so there is no bridge to test and
the HIL record validator no longer accepts `HG-06`. The identifier is kept so
that the other gates keep their numbers; it is not to be reused.

## `HG-07` — a real Edge Core, verified on a real host

**Owner issue:** #4, explicit child work (child issue number unassigned). **Procedure:** [real-package runbook](hil-runbooks/hg-07.md).

**Claimed.** Azazel-Nexus can verify a locally installed Edge Core package —
presence, version, digest, health and running state — and claims
`edge-baseline-ready` only when all five hold
([Edge package verification](edge-package-verification.md),
[#44](https://github.com/01rabbit/Azazel-Nexus/issues/44)).

**What CI executed.** `tests/unit/test_edge_package.py` and the
`Edge package verification` stage of `tools/e2e.py` write packages into a
temporary directory — correct, truncated, mis-versioned, digest-mismatched,
posture-enforcing, signature-claiming — and assert each of the five checks
fails on its own word. The contract those packages are written against is the
one Azazel-Edge commits, copied into `contract/azazel-edge-core/` and asserted
field by field against the constants this node reads.

**Why that is not the claim.** Every package CI inspected was written by the
test that inspected it. None of them was produced by the Azazel-Edge packager
on a real build, installed by a real deployment, or answered by a real
`azazel-edge-core --health`. `az-edge-probed` now exists and CI exercises it
end to end, but with a **fake** health command and a **fake** unit reader: no
real binary and no real systemd has answered it. A round trip through a real
artifact could differ in file layout, permissions, the installed path, in
what systemd reports for the unit, or in the health report a running binary
actually prints.

**What would settle it.** An Edge Core package built by
`packaging/nexus-core/nexus_core_package.py` on Azazel-Edge, installed at the
fixed location on the target host, `az-edge-probed` run there against the real
binary with a real D-Bus connection, and `azazel-nexus status` reading the
result it wrote. For the commissioned gateway, use the [gateway HG-07
record](hil-runbooks/hg-07.md#gateway-evidence) to attest the real gateway
package, identity, health, D-Bus states, grant, withdrawal and recovery. Until
the applicable procedure has run on hardware, the software side is
`software-complete, hardware-unverified` and nothing more.

## Lab demonstration output

[Lab demonstration](lab-demonstration.md) output never satisfies a hardware gate,
model admission, acceptance, or production activation. VM output and
`azazel-nexus-lab/` artifacts remain lab material regardless of signatures.
The persistent `/etc/azazel-lab/LAB-HOST` marker narrows the host to refusals
(`LAB_HOST_MARKER`) at HIL preflight/capture, Core reserve probing,
commission, commission review, and bootstrap approval publication. Removing it grants nothing.


## `HG-08` — commissioning storage unlocks only on approved boot

**Owner issue:** #242. **Procedure:** [commissioning storage at boot §6](commissioning-storage-at-boot.md#6-debian-13-measured-boot-for-first-light).

**Claimed.** On the pilot's Debian 13 UEFI Secure Boot chain, the dedicated
LUKS2 volume opens automatically only under the approved PCR measurements.
Activation waits for the mount result and independently checks signed evidence
and current inventory. The operator can recover manually from a trusted
boot and enroll an authorized update without storing a plaintext unlock
secret.

**What software tests cover.** The rendered unit has ordering-only storage
dependencies. The production evidence loader refuses a missing dedicated
mount even on a LUKS-backed parent, and refuses corrupt or untrusted evidence.
A VM can rehearse the boot, unlock, observed refusal and recovery mechanics.

**What would settle it.** Run the positive, refusal and recovery cases in
[§6.4](commissioning-storage-at-boot.md#64-hg-08-acceptance) on the isolated
pilot. Record the actual firmware and systemd versions, expected and observed
PCR comparison, mount and activation outcomes without hardware identifiers,
raw TPM logs or recovery secrets. The pilot's physical TPM, boot firmware
and evidence are required for this gate.
