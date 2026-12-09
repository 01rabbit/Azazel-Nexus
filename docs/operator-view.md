# The Operator Screen

Status: **implemented** (`src/azazel_nexus/operator_view.py`, Nexus#99).
What an operator sees after installation, and what they may safely do next.

Related: [M.I.O. runtime control plane](mio-runtime.md) ·
[Capability model](capability-model.md) ·
[Hardware gates](hardware-gates.md) ·
[Commissioning](commissioning.md) ·
[ADR-0016](adr/0016-remove-local-model-path.md)

The screen used to carry the model catalog, the offline import stages, the
network acquisition and five confirmations. The local model path left with
[ADR-0016](adr/0016-remove-local-model-path.md) (fetching, import, admission
and inference), and with it the catalog, import and acquisition sections, the
licence, import, acquisition and provider-admission confirmations, and the
admission-gate reasons. What remains is what still holds on a node that has no
AI provider. The read model carries it as `operator-view/3`.

## 1. What the screen shows

Two sections:

| section | rows |
| --- | --- |
| cognition (`M.I.O.`) | the commissioned profile ceiling, the provider state, and the fixed sentence below |
| resources | usable memory, the selected resource profile, disk, and the memory classes as possibilities |

The inputs it reads are the Core reserve record (`core_reserve`) and the
entry service's capability snapshot (`mio_entry_record`). It performs nothing.

## 2. Answers that are mechanical are not questions

RAM, disk and the selected profile are read and **shown**, never asked. A
question whose answer is already determined teaches an operator that their
answers do not matter, and the next question — one that really is theirs —
gets the same reflex.

The memory classes 8, 16 and 32 GiB appear as **possibilities**: what a host
of that class selects, with this node's class marked. A possibility is a
statement about hardware. Nothing is chosen, fetched or started because a
class appears, and a class is never evidence that a capability fits
([capability model](capability-model.md) §2).

The floors those possibilities are derived from are the selector's own,
imported rather than restated. [Support matrix](support-matrix.md) forbids
these numbers appearing with different values anywhere, and a screen carrying
its own copy is where they would first diverge.

## 3. An option that cannot be chosen is shown with its reason

Never removed. A screen where options quietly vanish is a screen where an
operator spends an hour looking for one that was never there.

Every operation carries `available` and a `reason`, and the reason is present
either way.

## 4. One confirmation

| confirmation | what it consents to | audit transition |
| --- | --- | --- |
| `profile` | what route selection may consider | `mio.profile.commissioned` |

The profile is the ceiling (`core`, `local-only`, `fastest-permitted`) that
commissioning records. It admits nothing by itself, and in this build there
is one route whatever it says. A new thing to consent to is added as a new
member of `Confirmation`, with its own row and its own transition, never
folded into an existing one's wording. Naming a transition is not writing
one; reading this screen writes none.

## 5. The provider row says there is none

`ProviderState` has one member, `unavailable`, with the one reason code
`no_provider_in_build`. No gate is consulted, because there is nothing for a
gate to admit: whatever the profile, the Core reserve or the entry service's
recorded health. The sentence below does not move:

> M.I.O. answers with the deterministic handoff; this build has no AI
> provider (ADR-0016)

M.I.O. advice is to be designed anew after first light
([ADR-0015](https://github.com/01rabbit/Azazel-Nexus/pull/489), under
review).

## 6. Reading this screen does nothing

Not by a guard that could be edited. `operator_view` performs **no I/O at
all**: it imports no `os`, no `pathlib`, no `hashlib`, no socket or HTTP
module, and calls no `open`. It therefore cannot import, hash, download,
admit, start anything, or write an audit event. The read adapter
(`operator_view_source.read_section`) reads its inputs and writes nothing.

A fact the calling account could not read is passed as `None`, and the row
says *not read* with a code: never absent or zero, which would each be an
answer to a question nobody could ask.

## 7. No authority

No state of this screen moves Edge authority, the action lease, enforcement
or activation. Only the Edge-owned deterministic arbiter decides and
enforces; `FULL → LITE → CORE` is a capability state, not an authority state.
