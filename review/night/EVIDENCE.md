# C′ night review evidence plan

Candidate: `b19461f732a33b5f9f16a27adf6128be12ab25f2`.
This directory contains synthetic, isolated review checks only. They do not count as
R2, R3, R4, R5 or R6 operational evidence and cannot approve a release.

## R3 migration and recovery order

1. Keep the uplink disconnected and hold all enforcement and dependent services.
2. At **pre-migration**, record C′, Edge 0.2.3, the signed inventory, Web-only policy,
   WAN denial, approval generation/sequence, security epoch, time floor, monotonic
   clock, audit sequence/head and an independently held audit prefix.
3. Stage the separately approved Edge 0.2.4 package on the same filesystem. Verify
   wrapper, manifest, payload, detached issuer signature, exact member set, binary,
   policy bytes and attributes. Do not start it.
4. At **pre-restore**, re-read every monotonic value and verify the old audit prefix.
   An old R restore may only be considered while the authenticated old floor is
   unchanged. Never restore S, activation/trust records, or old SSH diversion.
5. Restore only into the held offline target; journal and sync each step. A mixed or
   missing slot, unaccounted process, changed floor, failed prefix, non-Web mapping,
   WAN exposure or unknown NIC role stops the procedure.
6. At **post-recovery**, require Edge 0.2.4, ports 80/8080 only, direct WAN denial,
   no SSH diversion, nondecreasing approval/floor/clock values, preserved audit
   prefix and a verifying appended chain. Only then may a separate owner decision
   consider service start or uplink reconnection.

`r3.py` and `test_r3.py` exercise this contract with synthetic records. They make
no assertion about the pilot, physical NIC identity, persistence, LUKS, real keys,
real signatures or actual traffic.

## R4 same-incident and M.I.O. evidence

One immutable incident identifier must link the Edge alert, Nexus intake,
explanation, CLI status, UI record, audit entry and M.I.O. assessment. The incident
evidence hash presented to M.I.O. must equal the recorded incident evidence hash.
For alpha.1, M.I.O. is model-free advice only: `observe` or `notify`; it has no
enforcement authority. The test rejects identifier drift, SSH/non-Web traffic,
unverified audit, WAN exposure, evidence-hash drift and enforcement decisions.

## R5 accounting

Only monotonic elapsed time after recovery checks is credited. Wall time is a
cross-check with a tolerance of max(5 seconds, 0.1% of the span); gaps are reported
and never credited. Audit sequences must continue exactly at previous + 1.
Exactly two planned renewal boundaries are reported separately; 48 hours without
both renewals remains visibly incomplete. #644, any unplanned boot, unhealthy
service, changed grant, invalid chain or discontinuity is rejected. The result is
accounting data, never an automatic release decision.

## R6 evidence table

| Gate | Required operational evidence | Synthetic coverage here | Current claim |
|---|---|---|---|
| R2 | C′ clean build, authenticated Edge 0.2.4, owner Nexus signature, independent seven-field comparison | none; preflight contract only | pending |
| R3 | Pilot install/upgrade and three real checkpoints | rollback, Web/WAN and audit anomaly rejection | pending |
| R4 | One real outside-to-audit incident and matching M.I.O. advisory record | linkage and advisory-only rejection | pending |
| R5 | 48 credited hours plus two renewal boundaries on C′ | boundary and anomaly accounting | pending |
| R6 | Owner-reviewed release notes with every limitation and links to real records | this completeness map | pending |

Never replace a pending cell with PASS from an Actions result in this directory.
Actions proves only that the synthetic validators behave as specified.

## Management Mac: compare before any signing

Use a newly created empty owner-only directory (0700); do not overwrite or mix it
with C or 0.2.3 material. Do not copy a private key into it. Before asking the owner
to sign, independently record and compare:

| Item | Required value |
|---|---|
| Nexus C′ | `b19461f732a33b5f9f16a27adf6128be12ab25f2` |
| rejected historical C | `99b6e81cebf7b3898cc3aef6d95cf9817de42bee` (must not appear as statement commit) |
| unsigned Edge artifact ZIP | `50c98a7f61aa281f864df7427bc7bba80a479c09e262775a267a74955313902d` |
| Edge source | `b0a7346a8e5696b446107173dc96df9a5812deef` |
| Edge wrapper | `ebc48e6734cb760cc30cb7a2f57ff9031ccf6d905614ee63e2ffba3c53cfc537` |
| Edge manifest | `047007b78501ae59001e9a0224228aa1d4cf4b882898a6f78f0c20f3e922cf8d` |
| Edge payload | `4e55280ba36df0eeeab757f279f33beeafd6f75e7f21673ba0e46978fd28a3c6` |
| manifest sign target | 2440 bytes; `c0c6da85f779b5064df46426f722c3dd5ca43aa542646bc22089752d3528fb02` |

Confirm the ZIP contains exactly the six reviewed unsigned files, each is a regular
file, and the wrapper's four members equal the corresponding files byte-for-byte.
Reconstruct the Edge manifest signature target with C′ code and compare its size,
digest and bytes. Verify the real Edge detached signature against the approved Edge
issuer before Nexus assembly.

After the Nexus bundle and seven-line statement exist but **before** loading or
using the Nexus private key, independently verify: statement commit is exactly C′;
manifest repository identity is exactly C′ and clean; bundle filename and digest
match; both own wheel versions are 0.10.0a1; tag text is
`v0.10.0-alpha.1`; purpose/product are exact; there are exactly seven ordered
lines. Run the release-consistency checker with C′ for candidate, installed, soak
and tag-target only as a structural pre-sign rehearsal—those placeholder equal
values are not operational proof. A statement for C, an old signature, any digest
difference, unexpected file, nonregular file or extra output stops signing.
Record only redacted hashes and verdicts in #651; never post paths, keys or raw logs.


## Independent-review amendments

- `monotonic_clock` means CLOCK_MONOTONIC sampled inside one named boot only.
  It is compared only when two checkpoints have the same nonempty boot identifier.
  Persistent `time_floor`, approval/security counters and audit sequence remain
  nondecreasing across boots.
- The exact old Edge tuple is not inferred by CI. `approved_old_edge` must come
  from a separately collected, owner-approved pre-migration inventory. The review
  refuses an unapproved or malformed 0.2.3 tuple. Until the pilot inventory is
  collected, the operational R3 gate remains pending.
- R4 carries the evidence hash at Edge alert, intake, explanation, status, UI,
  audit and M.I.O.; every value must be identical.
- R5 credits `min(monotonic elapsed, wall span)` after the tolerance check, so
  clock disagreement can never add credited time.
- The GitHub Release body is a publication blocker: it must tell third-party
  verifiers to compare the signed statement's full `commit:` value with C′
  `b19461f732a33b5f9f16a27adf6128be12ab25f2`, not merely verify the Ed25519
  signature. The historical C statement/signature pair must never be distributed.
