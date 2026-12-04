# HIL preflight — may the 8 GiB campaign start on this node?

Status: **implemented, and it authorises nothing.** `azazel-nexus
hil-preflight` answers one question with one of two words. It takes no
sample, reboots nothing, activates no unit, admits no provider, runs no model
and reaches no network.

Related: [Core reserve measurement](core-reserve-measurement.md) ·
[Inventory confidentiality](inventory-confidentiality.md) ·
[Commissioning and Activation](commissioning.md) ·
[hardware gates](hardware-gates.md) ·
[Nexus #115](https://github.com/01rabbit/Azazel-Nexus/issues/115)

## 1. What it replaces

Starting a campaign used to mean a person transcribing twenty facts about a
machine into a conversation. Every transcription is a copy of an identifier
somewhere it does not belong, and a mistyped one is a fact nobody can check.
The node holds all twenty. It answers for itself, and the operator runs one
command.

## 2. What the command takes

```
azazel-nexus hil-preflight
```

For the gateway campaign, select its topology explicitly.

```
azazel-nexus hil-preflight --gateway
```

The gateway workflow asks for separate WAN, protected wired and protected AP
assignments. Confirm transit capture on `br0`, management over the protected
LAN, and recovery from the local console. The gateway commissioning draft
and full proposal include these three scope choices for the operator to sign.
A dedicated passive observation adapter is optional. Before
writing the encrypted gateway preflight record, the runtime verifies the
running `br0` has exactly the selected wired and AP ports, the WAN has no
bridge master, and the wireless device is up in AP mode. An unavailable
topology blocks the preflight. This check leaves links, forwarding and AP
configuration untouched. Signature review, capture and traffic acceptance
remain separate steps.

The command takes no operator, timestamp or identifier.

Run the installed command in a local interactive terminal. Choose each role
from the options shown. Type `CONFIRM` or `NO` when asked to confirm.
The terminal hides the host label and approval ID as you enter them.

A command line is read by everyone on the host — `ps`,
`/proc/<pid>/cmdline`, the shell's history file — so a name passed as an
argument is a name published to all three, by the operator, in the act of
asking whether they may begin. It is also the one place an identifier ends up
without anybody deciding to put it there.

| instead of | the node uses |
| --- | --- |
| `--operator <name>` | the **local principal** the kernel reports for the process: `uid:…/gid:…`, which is an account and not a person |
| `--at <timestamp>` | the node's **own clock**, with its **boot ID**. An audit whose instants were chosen by the thing being audited records a story rather than a sequence |
| an asset ID on the line | the wizard's prompt, whose answer reaches the encrypted record and nothing else |

Both the principal and the instant are written to the encrypted commissioning
record and printed nowhere. The boot ID reaches the audit only inside the
HMAC: two runs on separate boots have to be distinguishable there, and the
boot ID itself is raw identity that may not appear.

The internal path options are paths the node reads itself from, and every one
of them is hidden — an operator who had to name them could name one that
describes a different machine.

**What an operator is shown while choosing is narrower too.**
`commissioning.describe_for_operator` carries the serial and the device ids;
the preflight shows the physical label and the slot. A terminal is not one of
the two places raw identity may go.

## 3. Two answers

`HIL_PREFLIGHT_READY` or `HIL_PREFLIGHT_BLOCKED`. There is no `PARTIAL`, no
`READY_WITH_WARNINGS` and no `PROBABLY` — **a preflight with a middle value
is a preflight somebody proceeds from.** The absence is structural:
`hil_preflight.OUTCOMES` has two entries and a result carrying anything else
cannot be constructed.

## 4. One platform

The campaign is for **Debian 13 / amd64** — the program's initial platform
baseline ([program plan §15 OF-07](https://github.com/01rabbit/Azazel/blob/main/docs/roadmaps/nexus-boot-program-plan.md), adopted in
[ADR-0002](adr/0002-debian-13-baseline.md)).

A host that is not on it is blocked: `A-2` when the architecture is not
`x86_64`, `A-3` when `os-release` does not report `ID=debian` and
`VERSION_ID=13`. The match is on those two identifiers and **never on
`PRETTY_NAME`**, which is a sentence a vendor may rewrite between point
releases — a host whose prose was edited would pass or fail for a reason that
has nothing to do with what is installed.

This is not a preference. `HG-05` measures a reserve under one kernel, one
allocator and one service manager, and those belong to the distribution: a
record taken on another is a record of another platform, and nothing here can
say by how much they differ.

## 5. What it establishes, and who establishes it

| | established by | items |
| --- | --- | --- |
| `A-1` … `A-11` | the node, read-only | memory class, architecture, distribution, kernel, capacity, free space, LUKS, TPM, wired and wireless inventory, connectivity |
| `B-1` … `B-9` | the operator, explicitly | management and observation in the passive campaign, protected LAN administration, console recovery and the three gateway paths in the gateway campaign, every remaining interface left unassigned, whether external communication is forbidden, who, when, the asset or anonymous host ID, approval for reboots, administrative rights |

**No role is inferred.** An interface with no answer is *unanswered*, which
blocks; it is not *unassigned*, which is something an operator chose.
`docs/commissioning.md` §4 forbids resolving a role from an interface name, a
carrier, a link state or a route, and the preflight holds no role-to-interface
mapping to get wrong.

Connectivity (`A-11`) is read from the kernel's own view and is **never handed
to the role path**. It is a fact about the node, not about which port does
what.

## 6. What a reader is shown

| blocked | ready |
| --- | --- |
| the classification of each missing item — `A-4`, `B-2` | the anonymous host ID |
| | the record generation |
| | the key-protected HMAC fingerprint |
| | the classification of the approved roles, and how many interfaces were left unassigned |
| | that the node is the 8 GiB class |
| | the runbook ID |

**No value from the inventory appears on either path.** A blocked answer names
what is missing, because the name is what the operator needs; the value of the
facts that are present is not.

## 7. Where raw identity goes

Exactly where [inventory confidentiality](inventory-confidentiality.md) §3
says: the permanent MACs, the serials, the TPM identity, the asset ID and the
detailed interface inventory are written to the **commissioning record on
encrypted storage** and to nowhere else. Not the terminal, not the journal,
not the audit, not a report.

The audit receives the closed list of §4 of that document: the anonymous host
ID, the record generation, the transitions, the approval ID, the HMAC
fingerprint, and the outcome with the classification of what blocked it.

Both modes store the fields covered by the commissioning record digest. The
passive record retains its original format. The gateway preflight record has
schema `azazel-nexus/hil-preflight-record/v2` and includes the three confirmed
gateway paths. Both use the same composite interface identity policy.

## 8. A refusal writes nothing

If the encrypted-storage prerequisite does not hold — no LUKS-backed device
under the record directory, or no protection key — the raw inventory has
nowhere it may go, **so it goes nowhere**: the record is not written at all,
and the answer is `HIL_PREFLIGHT_BLOCKED` against `A-7` and `A-8`.

Such a host is refused for hardware-in-the-loop measurement and for
operational deployment, and may be used for diagnostics only. A preflight that
wrote the record and then complained about the storage would have already done
the thing it was refusing. The refusal lives in the one
function that writes raw identity, so the next caller cannot route around it.

## 9. How the node reads itself

The command reads files and kernel metadata without invoking external commands.

| fact | source |
| --- | --- |
| LUKS | `dm/uuid` under `/sys/dev/block/<major>:<minor>`, which device-mapper sets to `CRYPT-LUKS…` |
| TPM | the presence of a device under `/sys/class/tpm` — presence only; the TPM's identity is raw identity and is not read |
| memory class | `/proc/meminfo`, through `resource_profile`, which already owns that reading |
| interfaces | `azazel_nexus.inventory` for sysfs and the runtime's read-only Netlink reader for the kernel's permanent MAC |

A LUKS check that shelled out to `cryptsetup` would report "not encrypted" on
a host where the tool is merely absent — the wrong answer in the one direction
that matters.

## 10. What it still does not decide

A ready preflight says a campaign **may begin**. It is not a measurement, not
a reserve, not an admission and not an approval. `HG-05` is closed by the run
in [the measurement procedure](core-reserve-measurement.md) §5, and what that
run produces is refused or admitted by the gates named there — none of which
this command touches.
