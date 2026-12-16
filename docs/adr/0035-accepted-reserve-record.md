# ADR-0035 · Carrying an attested campaign reserve to the node

Status: **proposed (2026-12-16)**. Design only. The owner asked on 2026-12-16
for this design to be drafted; that request starts the design work and does
not approve any runtime. Nothing in this ADR is implemented, no reader or
writer named here exists, and it changes nothing in the
[first light](../first-light.md) scope
([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)).
No tracking issue: the consumer,
[#68](https://github.com/01rabbit/Azazel-Nexus/issues/68), is closed
`deferred-after-first-light`, and per R-05 it is not reopened without an
explicit owner request. This ADR exists so the design is written down and
argued with, not so it is built.
Material: [HG-05 pilot run record](../evidence/hg05-pilot-8gib-2026-12-15.md)
and [Measuring the Core reserve](../core-reserve-measurement.md) §8.

## Context

HG-05 has been measured. The 8 GiB pilot campaign of 2026-12-15
(`hg05-8gib-2026-12-15`, class `8GiB`, profile `core`, three runs on distinct
boots) validates and attests at **87 MiB**, and its bundle sits in the owner's
protected HIL archive outside every Git checkout. The register row in
[hardware-gates.md](../hardware-gates.md) nevertheless still reads
`unmeasured`, and the node still refuses every provider for having no reserve.

The reason is not an operator step that nobody took. It is that no document
exists that the node would accept:

- `core_reserve.load_reserve()` reads one file,
  `/var/lib/azazel/run/core-reserve.json`, and `parse_record()` admits only
  `azazel-nexus/core-reserve/1` through `/4`. A
  `azazel-nexus/core-reserve-campaign/v1` document is refused by name, and
  then again for missing `provenance`, `profile`, `host_digest`,
  `harness_version`, `subsystems_active` and `samples`.
- [Measuring the Core reserve](../core-reserve-measurement.md) §8 forbids
  copying any run to that path. A run is not the campaign: run 3 happens to
  carry the maximum, but nothing on the node would check that the right run
  was chosen, so installing it would install a different artifact from the one
  that was validated.
- The reserve the campaign produces is an **aggregate** — the maximum of three
  runs' maxima (§7) — and the accepted schema derives its number from one
  record's own `samples`. There is no field in it for a number that no single
  run's samples support.
- Nothing consumes `hil_records.Validation.reserve_mib`.
  `tools/hil_evidence.py` validates and reports; it writes nothing a node
  reads.

The repository already names the missing step and declines to define it.
`core_reserve_probe.write_record()` says so in its own docstring: *"The legacy
admission path is deliberately not promoted by this sampler. Campaign
validation/attestation must precede operator promotion there."* **Operator
promotion** is the thing that does not exist. This ADR is its design.

Two constraints frame every option. Carrying a reserve to the node is new
runtime on the path that gates provider admission, so R-08 puts it behind an
approved ADR and its prerequisites. And the campaign bundle, its signatures
and the operator key are deliberately kept off the node
([hil-evidence-records.md](../hil-evidence-records.md),
[ADR-0031](0031-console-recommissioning-signing.md) D1 (a)); whatever the node
reads must not drag them back on.

## Options

**A. Teach `load_reserve()` the campaign schema.** The node would parse
`azazel-nexus/core-reserve-campaign/v1` directly and take
`Validation.reserve_mib`.

Rejected. Honest campaign validation is not a parse: `validate_record()`
requires every run attested against a signed bundle manifest and the operator
public key, and refuses to grant admissibility when verification is missing —
it degrades to `shape_only`, never to admissible. Satisfying that on the node
means putting `hil_records`, signature verification, the bundle directory and
a key on the admission path, which is exactly what ADR-0031 D1 (a) keeps off
it. Accepting the schema *without* that verification would make the node trust
an in-record attestation status, which `validate_record()`'s own docstring
forbids ("Never trust an in-record attestation status").

**B. A node-local accepted-reserve record, written once by an operator
ceremony.** Recommended; the decisions below are B.

**C. Install the maximum run as the record.** Rejected: forbidden by §8, and
it installs an artifact other than the one that was accepted.

## Decision

D1. **Authority does not move.** The accepted reserve is a resource fact, not
a security decision. It changes the resource gate from *refusing for want of a
number* to *deciding against the measured envelope* exactly as
[core-reserve-measurement.md](../core-reserve-measurement.md) §9 already
describes, and nothing else. Edge remains the only authority for the decisions
it holds; the approval gate after the resource gate stays refused, because it
is not implemented and #68 is closed. A node with an accepted reserve still
admits no provider.

D2. **A new schema, not a wider `core-reserve/4`.** The accepted reserve is a
different kind of document from a run: it carries no `samples`, it is signed
by a person rather than produced by a sampler, and its number is an aggregate
over boots. Widening `/4` would mean a record that is admissible with or
without samples, which removes the validator's floors (`MIN_SAMPLES` 30,
`MIN_DURATION_SECONDS` 300, all five `REQUIRED_SUBSYSTEMS`) for anything that
claims the new shape. Proposed name:
`azazel-nexus/core-reserve-accepted/1`, at its own path,
`/var/lib/azazel/run/core-reserve-accepted.json`. The legacy path and its
reader keep their current meaning and their current refusals.

D3. **What the record carries.** Digests and provenance, never identifiers:
`schema`; `provenance` (`MEASURED` or `FIXTURE`, same vocabulary and same
by-name refusal as the run reader); `class` and `profile`; `reserve_mib`;
`campaign_run_id` and the canonical SHA-256 of the validated aggregate;
`host_digest` and `harness_version`, matching the campaign's; who accepted it
and when; and the signature. No serial number, MAC address, TPM identity or
asset ID — the host is named by its HMAC digest only, as the campaign already
names it.

D4. **Who writes it, with what privilege.** No new root unit. The activation
controller and `azazel-recommission@.service` stay the only two, and no unit
gains `CAP_SYS_ADMIN`, an AppArmor profile, or an internet address family. The
record is produced off-node from the archived bundle and installed by the same
operator path that installs other node state; the writer is an operator
ceremony, not a service. `hardening.py` names no unit profile for the probe or
for a promotion step today, and this ADR adds none.

D5. **Verification at read.** The node verifies the signature against the
installed operator public key, and refuses unless `class` and `profile` equal
the profile the node has actually selected — a reserve measured for `core` on
`8GiB` is not evidence for any other profile. A record that fails either check
is refused; the node never falls back to the legacy path, to a class floor, or
to a default.

D6. **One class at a time, never scaled.** [capability-model.md](../capability-model.md)
§2 is explicit that a hardware class is never evidence that a capability fits.
An accepted reserve for `8GiB`/`core` says nothing about any other class or
profile, and must not be extrapolated, interpolated, or carried forward to the
production machine the pilot builds up to. Each class that needs a number
needs its own campaign.

D7. **The committed-measurement guard extends first.**
`tests/unit/test_core_reserve.py::test_no_measurement_is_committed_anywhere`
offers every JSON file in the distribution to the reader and fails if one is
accepted as `measured`. Before any reader for the new schema is written, that
test must offer every distribution JSON to the new reader as well. A `FIXTURE`
record stays refused by name in both.

D8. **Withdrawal is removal.** Removing the file returns the node to refusing,
with no cached number and no grace period. There is no "accepted once,
accepted forever": a recommissioning, a profile change, or a harness change
that invalidates the campaign invalidates the record, and the node refuses
again until a new one is installed.

D9. **First light is unchanged.** Neither governed M.I.O. unit runs during
first light, nothing in first light reads a reserve, and this ADR adds no step
to it. It is work for after [#478](https://github.com/01rabbit/Azazel-Nexus/issues/478).

## Consequences

- The HG-05 register row can stop being read as "nobody measured it". Until
  this ADR is accepted and built, the honest statement is the one
  [hardware-gates.md](../hardware-gates.md) and the run record now make: the
  campaign is attested, and no record could be installed.
- Nothing in the resource gate's current refusals changes. A node with an
  accepted reserve refuses providers one gate later, at approval, which is
  still unimplemented ([mio-runtime.md](../mio-runtime.md) §3). The number
  alone admits nothing.
- The campaign bundle, the operator key and `hil_records` stay off the node.
  The node gains one signature check and two equality checks.
- Three documents gain a pointer once this is accepted:
  [core-reserve-measurement.md](../core-reserve-measurement.md) §8,
  [hardware-gates.md](../hardware-gates.md) HG-05, and the run record's §7.
  They are not edited here, because the ADR is proposed, not accepted.

## Fixtures

None are added by this ADR, and none should be: no reader exists to pin a
contract against, and a fixture in a schema nothing parses is an unchecked
claim about a shape. When the reader is built, the fixtures it needs are a
valid `MEASURED` record, a `FIXTURE` record refused by name, a record whose
`class`/`profile` disagree with the selected profile, a record with a bad
signature, and a missing file — each asserting refusal, and the valid case
asserting the reserve the campaign attested, not a round number.

## Not decided here (owner)

1. Which key signs an accepted reserve: the operator key that signs HIL
   bundles, or an ADR-0032 delegated, scoped, short-lived key.
2. Whether the ceremony is a console operation under
   [ADR-0028](0028-operator-console-operations.md) D6 — which would need a new
   operation, and D1 permits only the operations D6 lists — or an off-node
   step whose output is installed like other node state.
3. Where the accepted campaign's digest is recorded outside the node, so that
   a record on a node can be traced back to a bundle in the archive.
4. Whether `reserve_mib` is the attested maximum alone (§7) or a maximum plus
   a declared margin, which §7 calls out as a change of policy.
5. Whether the production machine the pilot builds up to needs its own
   campaign, or whether its first boot inherits nothing and refuses until one
   is run.
