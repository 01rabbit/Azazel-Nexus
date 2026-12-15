# Deployment candidates — what a machine has to be, and the one pilot entry

**One machine is named here, in the table of §1 and nowhere else: the
`8 GiB pilot target` the owner ratified on 2026-12-02.** It is named because
the first campaign needs a device under test, not because it has been tested.
No machine is supported, qualified or hardware-verified, and the compatibility
table of [support matrix](support-matrix.md) §6 stays empty until a gate has
passed with a linked record.

**The first pilot machine was selected by owner decision on 2026-12-02**
([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)). Being chosen
produces no result. Every claim about it waits for the gate that would settle
it, and this document is still what the choice had to satisfy.

Related: [support matrix](support-matrix.md) ·
[hardware gates](hardware-gates.md) ·
[HIL preflight](hil-preflight.md) ·
[Core reserve measurement](core-reserve-measurement.md) ·
[capability model](capability-model.md) ·
[Nexus #115](https://github.com/01rabbit/Azazel-Nexus/issues/115)

## 1. The three states an entry could be in

So that a machine, once there is one, is described as what it is rather than
as what somebody hopes.

| state | what it means | what it does **not** mean |
| --- | --- | --- |
| `evaluation candidate` | a machine under consideration. **No HIL has been run on it** | not tested, not supported, not recommended |
| `8 GiB pilot target` | the machine chosen for the first campaign ([#115](https://github.com/01rabbit/Azazel-Nexus/issues/115)) | the campaign has not produced a result by being chosen |
| `hardware-verified` | a hardware gate has passed on it, with a linked evidence record | valid for **that** entry only: a machine whose firmware version differs is a different entry until tested ([support matrix](support-matrix.md) §5) |

An entry reaches any of these only with **owner ratification and a linked
evidence record**. A name in a document is not an entry.

**No row may be `hardware-verified` yet.** A linked file is not enough: the
record has to be shown to belong to this entry (the machine, its firmware
version and configuration), to name the gate, and to be a passing result.
Until a check that does this against the HIL record contract exists, the
test of this document refuses every `hardware-verified` row. Adding that
check is its own pull request, and comes before the first such row.

| System | State | RAM class | Evidence |
| --- | --- | --- | --- |
| Panasonic TOUGHBOOK CF-20 (CF-20E0193VJ), used unit | `8 GiB pilot target` | nominal 8 GB, usable MiB unmeasured | owner ratification: [#478](https://github.com/01rabbit/Azazel-Nexus/issues/478), [#115](https://github.com/01rabbit/Azazel-Nexus/issues/115) |

The RAM class is the vendor's nominal figure. The class the selector assigns
is read on the machine from usable MiB after firmware reservation, and the
integrated GPU takes part of the same memory. Nothing in this row is a
measurement.

## 2. What the product says the machine must be

Every row is quoted from where it already stands; none of it is new here.

| requirement | source |
| --- | --- |
| a **generic rugged x86_64 Linux PC, at the resource class actually deployed** — not a named model and not any particular vendor's box | [hardware gates](hardware-gates.md) |
| architecture `x86_64`; other values are rejected by product admission | [support matrix](support-matrix.md) §3 |
| **Debian 13 / amd64** — the program's initial platform baseline. systemd, nftables, `tc`, cgroup v2, TPM 2.0 tools and LUKS2 come from it; the kernel series is whatever it ships and is recorded per entry, not declared | [program plan §15 OF-07](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/nexus-boot-program-plan.md); [ADR-0002](adr/0002-debian-13-baseline.md); [support matrix](support-matrix.md) §3 |
| a headless console MUST be supported; a touchscreen is an optional presentation device | [support matrix](support-matrix.md) §3 |
| UEFI with Secure Boot enabled by default where supported. **LUKS2 required**; a TPM2 key protector optional, a recovery passphrase required. A host that cannot provide LUKS2 is refused for HIL and for operational deployment, and is diagnostics-only | [program plan §15 OF-07](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/nexus-boot-program-plan.md); [support matrix](support-matrix.md) §3 |
| serviceable storage, battery power, touchscreen or external display support, and controllable network interfaces | [README](../README.md) |
| two or more labeled network adapters, and a passive tap or approved capture method | [operations](operations.md) |
| an interface layout **unknown until inventory** — roles are confirmed by an operator, never inferred | [commissioning](commissioning.md) |
| a Raspberry-Pi-class device, a laptop or a workstation may exercise the harness; **a record from one is not admissible** | [Core reserve measurement](core-reserve-measurement.md) §5 |

### The resource class, as the selector reads it

Usable RAM in MiB **after firmware reservation**, never nominal size.

| usable MiB | class |
| --- | --- |
| `< 7168` | `diagnostic` |
| `7168` – `15359` | `core` — **this is the 8 GiB class** |
| `15360` – `31743` | `lite` |
| `>= 31744` | `standard` |

The thresholds are nominal minus a 1024 MiB firmware-reservation allowance
([capability model](capability-model.md) §2). The profile names a hardware
class and not a capability.

## 3. What the 8 GiB pilot requires

The first campaign is fixed to **one 8 GiB-class rugged x86_64 Linux PC**
([#115](https://github.com/01rabbit/Azazel-Nexus/issues/115)). Its evidence is
valid for the 8 GiB class only: **one class's record says nothing about
another's.**

Before a campaign may begin, the target itself establishes `A-1`…`A-11`
(read-only inventory) and the operator settles `B-1`…`B-9` (explicit
decisions and approvals). Both lists, and what may be printed about them, are
[the HIL preflight](hil-preflight.md) — which is run on the target as

```
azazel-nexus hil-preflight
```

and answers `HIL_PREFLIGHT_READY` or `HIL_PREFLIGHT_BLOCKED`.

The measurement conditions are [the procedure](core-reserve-measurement.md)
§5–§7 and are not restated as numbers here, because a second copy of a
threshold is the copy that goes stale.

## 4. What must not be written here

- a machine name, before owner ratification and a linked evidence record
- any claim that a machine is "supported", "recommended", "field-proven" or
  suited to any particular duty, from its name alone
- raw identity of any machine — permanent MACs, serials, TPM identity, asset
  IDs. Those live in the encrypted commissioning record and nowhere else
  ([inventory confidentiality](inventory-confidentiality.md)). An entry
  identifies a machine by the composite identity of
  [support matrix](support-matrix.md) §5, recorded where that document says

## 5. The device under test and a deployable entry

§1 names one machine because the first campaign needs a **device under test**.
A machine a unit could be issued is a different question, and this document has
never separated the two. This section separates them.

**Target contract.** No deployable entry exists. None may be added before the
owner ratifies it with a linked record, on the same terms §1 sets for every
entry, and nothing here changes what the first campaign needs.

A gate answers what it asked of the machine in the room. Issuing a machine asks
three things a passing gate does not: who can still supply this configuration,
for how long, and who repairs it. So an entry offered as deployable MUST carry,
**in addition to** §2:

| requirement | what §2 leaves open |
| --- | --- |
| **new-unit provenance** — the entry names a configuration that can still be ordered, not a second-hand example of one | §2 asks what the machine *is*, never where it came from or whether another can be had |
| a **supply window stated as a date** — how long that configuration can be ordered | a gate passes on the machine in the room, which may already be out of production |
| a **component-origin record**, kept where [inventory confidentiality](inventory-confidentiality.md) says identity is kept | §2 constrains the platform, not the provenance of its parts |
| a named **repair and spare-parts path**, batteries and storage included | §2 requires *serviceable* storage and battery power; it does not ask who services them |
| environmental and electromagnetic qualification **stated per test method**, each method named with its own result | a grade or an adjective is the kind of claim §4 refuses; a named method with a result is evidence |

A second-hand example of a configuration MAY be the device under test. It MUST
NOT be the basis of a deployable entry, and a gate it passes carries to no new
unit of the same name: a machine whose firmware version differs is already a
different entry (§1).

### What this section does not establish

It adds no row, promotes no state and makes no machine deployable. It names no
duty any machine is suited to, and does not widen [first light](first-light.md),
whose target is still the device under test of §1. Whether a deployable entry is
ever opened is an owner decision with a record of its own.
