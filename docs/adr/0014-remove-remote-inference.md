# ADR-0014 — Remove the remote inference transport and the remote M.I.O. opt-in

Status: **accepted (2026-12-02), owner decision.** Recorded by PR3 of the
first-light clean-up; the remote candidate's removal (PR3b) is recorded
[below](#pr3b-the-remote-candidate).

## Decision

The remote inference path is removed from this repository, not disabled. That
covers:

- the transport `azazel-mio-remoted.service` (`az-mio-remoted`), its
  `remote.infer` verb, its socket leaf `/var/lib/azazel/run/remote`, its
  directory `/var/lib/azazel/remote` (the commissioned Provider Registry), and
  the `azremote` account and group;
- its pinned mTLS egress client (`inference_egress`) and the sanitizer's
  signed envelope (`remote_envelope`);
- the remote opt-in on the entry service: the operator verbs
  `mio.remote.opt_in.status`, `.set` and `.withdraw`, the consent store and
  send gate (`mio_remote_consent`), the start-up recovery of an unrecorded
  withdrawal, and the router's remote attempt and remote recheck;
- the remote socket client and the remote readiness probe;
- the activation capability `remote_inference_transport` and the unit's
  definition, profile (`is_inference_transport`), grant marker and installer
  steps;
- the shared vector `mio.consent`, which is kept as a retired vector with its
  whole history (`tests/vectors/digests.json`, `retired_vectors`).

The removed code and documents (`docs/remote-inference.md`,
`docs/remote-commissioning.md`) are on `archive/pre-first-light` and in the
history before this change.

## Who decided, and when

The owner, on 2026-12-02, in the session that narrowed development to
[first light](../first-light.md) ([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)).
`AGENTS.md` listed remote inference and remote M.I.O. as "being removed
next". The owner chose three things for this removal:

1. **Two pull requests.** PR3 removes the transport, the opt-in, the unit,
   the account, the egress and the wiring. The route model keeps its remote
   candidate, which is never permitted, and the status read model is
   unchanged. PR3b removes remote from the route model and the status read
   model (with the golden text that shows it).
2. **An older build's records are accepted and not shown**, as in PR2b.
3. **Residue is handled as in PR1 and PR2**: refused, reported, retired by
   hand, never removed automatically.

## Why

- First light (I0–I3 on the 8 GiB pilot machine) does not use it. The loop's
  explanations are the model-free fast assessment and the deterministic
  handoff.
- It could not send: no Provider Registry was ever commissioned, no key held
  the sanitizer role, and the shipped transport was `None`, so the unit was
  never wired and never granted. It was the second unit allowed an internet
  address family, and the only one that could push what the node observed.
  Code that is present and can never run reads, to a person and to an agent,
  as pending work.

## What changes in behaviour

- The entry service no longer reads a consent store. The remote admission it
  passes to the router always reads as "no opt-in".
- The router does not take any caller's word for it either: an admission
  that permits remote is replaced, before the selection is made and recorded,
  by one that excludes remote (`excluded_by: no_endpoint`, "the remote
  inference transport was removed"). So remote is never in a recorded
  permitted set, never selected and never attempted, whoever calls the
  router. Should a remote route reach the attempt loop anyway, it is recorded
  as `mio.route.not_started` with `remote_removed`, counts as no AI attempt,
  and the request goes to the handoff with that cause.
- The capability reading keeps its shape until PR3b: the remote health is the
  fixed word `remote_unavailable`, which is what the removed probe read on
  every node (there was never a transport socket). The local probe alone uses
  its share of the probe budget.
- `terminal_for` no longer reads `not_sent` as a sanitiser refusal; nothing
  answers `not_sent` any more, and it is `failed` like any other unknown
  reply. This changes the pinned `mio.route` vector in that one entry.
- `ServiceProfile` has no `is_inference_transport` field; the artifact
  fetcher is the only unit allowed an internet address family.

## Older records

- The route ledger's opt-in rows (`mio.remote.opt_in.set`,
  `mio.remote.opt_in`, `mio.remote.opt_in.withdrawn`, the late and settlement
  records that carry one) stay in the chain as written. The entry service
  verifies them with the chain on start and otherwise leaves them alone; it
  appends after them.
- The consent store (`/var/lib/azazel/state/mio/remote-consent`: `opt-in.json`,
  `send.gate`, `send.seal`) is never read, changed or removed by this build.
  It is audit evidence, not residue. A store that still holds a grant in force
  permits nothing: nothing reads it.
- Nothing shows either: `status`, the UI and the handoff for every principal
  carry none of it.
- **A withdrawal the old build committed and did not record.** The old build
  wrote a withdrawal to the store first and its `mio.remote.opt_in.withdrawn`
  row second; a stop between the two left the row missing, and its next start
  wrote a late record from the store (#471). This build does not: the
  recovery left with the opt-in, and this build never reads the store. Such
  a host keeps the gap as it is. The withdrawal itself is recorded in the
  store's last record (`opt-in.json`: generation, operator, time, reason),
  which this build keeps unchanged; that record is the audit evidence for it,
  and an auditor reading the route ledger of such a host reads the store
  beside it. Nothing is lost by the gap: a withdrawal only ever narrowed, and
  this build permits no remote route whatever either says.
- `tests/unit/test_pre_pr3_records.py` checks this against state the build
  before PR3 (`bd70a5a`) wrote with its own writers
  (`tests/fixtures/pre-pr3-mio/`), in three end states: a grant withdrawn and
  partly re-set; a grant still in force; and a withdrawal committed to the
  store whose row the old process never wrote. For each: a restart, a request
  and a second restart, with the ledger only appended to (no late record, no
  recovered row), its chain verifying, the store's bytes unchanged, remote
  never permitted in any recorded selection, and `status`, `/api/view` and
  the handoff for `root`, `operator` and `ui` showing none of it.

## PR3b: the remote candidate

PR3b removes what PR3 left in the route model and the status read model. The
owner chose, on 2026-12-02 before the change:

1. **`FULL` without `remote_cognition`.** The capability is taken out of the
   list, not kept as one that is always unavailable. `FULL` is every
   capability that is left (`extended_knowledge`, `knowledge_lite`,
   `local_cognition`, `edge_baseline`), and status no longer lists
   `remote_cognition` as lost.
2. **Three profile words, and `remote-disabled` retired.** `core`,
   `local-only` and `fastest-permitted` keep their values, and commissioning
   keeps mapping `CORE`/`LITE`/`FULL` to them. `fastest-permitted` is the
   soonest of the permitted routes, which are now the local model and the
   deterministic handoff. `remote-disabled` is no longer a profile; no path
   ever produced it on a node.
3. **Every remote-only dimension and display removed.** A new capability
   reading has the ceiling, the resource gate and the local route's health,
   and no `trust`, `topology` or remote health. Status and the UI show no
   remote line or word, and the golden text and the shared vectors are
   regenerated with a history entry.

### What is removed

- `Route.REMOTE`, the remote branch of `select_route` and its
  `remote_enabled` input, the remote candidate of `route_selection.select`,
  the remote-only terminal words (`remote opt-in withdrawn`, `mutual TLS did
  not hold`, `sanitisation did not hold`) and "remote work" in the shedding
  order;
- `remote_trust` (the remote permit layer), and in `mio_profile` the opt-in,
  its prerequisites, its withdrawal, the in-flight disposition and
  `remote_reachable`;
- in the router, the remote admission it took and replaced, and the
  `remote_removed` not-started path; in the entry service, the remote health
  word and the `remote` and `remote_trust` fields of `mio.entry.availability`;
- in the cognition reading, the `remote` field, the `HYBRID` state and the
  topology reason;
- in status and the UI: `Remote M.I.O.` under external modules, "remote
  M.I.O. disabled" in the cognition row, `remote_cognition` among the lost
  capabilities, and in the operator view the remote consent input and row
  and the remote opt-in operation; in the handoff package, its
  `remote_route` note.

The degradation condition `remote_path_unreachable` keeps its key because
SO-06 names its case by it ([service objectives](../service-objectives.md));
see [below](#so-06-and-the-advice-boundary).

### Versions

ADR-0007 D6 makes removing a field a new major version, and a snapshot that
changes shape a new schema. So (after review of #487):

- the status read model is `status-view/2`. `ui_model` and the UI's fixture
  loader accept `/2` only; a reader of `/1` (the build before) refuses it
  (`read_model_refused`);
- its operator view is `operator-view/2` (without `inputs.remote_consent`);
  `ui_model` copies `/2` only, and a reader of `/1` shows the section as
  `pending` with `section_version_unsupported`;
- entryd writes `mio-status/v2` (reasons without `trust`, `topology` and
  `health.remote`). `operator_snapshots.read_mio_status` lists exactly `v1`
  and `v2`: a `v2` file in this build's shape, a `v1` file in the older
  build's shape (converted and shown without the remote dimensions, and
  carrying its own schema in the status copy), and nothing else; a `v1`
  file in the new shape or a `v2` file in the old one is refused. The
  reader of the build before lists `v1` only and refuses `v2`.

`tests/unit/test_pr3b_versions.py` runs the readers of the build before
(`fbd6d87`), kept verbatim under `tests/fixtures/pre-pr3b-readers/`, against
this build's output and checks that each refuses it; and this build's readers
against `v1` and `v2` snapshots, strict both ways.

### SO-06 and the advice boundary

The condition `remote_path_unreachable` keeps its key, which SO-06 names its
case by. It faults the M.I.O. entry service's `mio.advise` boundary, now the
component `mio_entry`. `local_cognition` depends on both the local model and
that boundary, so a fault at the boundary loses local cognition even while
the model is running; the condition says so and no longer promises local
cognition continues. `local_model_absent` remains the model itself. SO-06
checks the loss against its own written-out table (`so06_replay.EXPECTED_LOST`),
and a degradation that kept local cognition fails it. Renaming the key and
deciding what SO-06's requirement R6 ("remote cognition") becomes are
tracked in [#488](https://github.com/01rabbit/Azazel-Nexus/issues/488).

### Older records

- **Capability records** in the route ledger with the old shape (`trust`,
  `topology` and `health.remote` beside the rest) are accepted:
  `mio_status.read_reasons` checks them against the old build's vocabulary
  in full and returns them without the remote dimensions. `status`, the UI
  and entryd's snapshot show only the profile, the resource reason and the
  local health. A mix of the two shapes is refused, as any record outside its
  vocabulary is.
- **The entry service** restores such a record as written, so a carried
  record that opens a new day repeats it exactly; its first sample, which has
  no remote dimension, differs and is recorded as a change in this build's
  shape. Nothing is rewritten.
- **An operator snapshot** an older build left on disk (`mio-status/v1` with
  the remote dimensions) is read the same way until entryd's first rewrite.
- **Selection, availability, terminal and not-started rows** that name the
  remote route, the `remote-disabled` profile or a retired terminal word are
  verified with the chain and never read; nothing in this build parses them.
- `tests/unit/test_pre_pr3b_records.py` checks this against state the build
  before PR3b (`fbd6d87`) wrote with its own entry service, router and
  snapshot writer (`tests/fixtures/pre-pr3b-mio/`): status and `/api/view`
  for the operator and the UI copy before entryd restarts, a restart, a
  request and a second restart with the ledger only appended to, and status
  after it. `tests/unit/test_pre_pr3_records.py` keeps running against the
  older PR3 fixture.

## Residue on an older host

`retired_residue.REMOTE_INFERENCE` covers what an older build left: the unit
file, drop-in and mask link, the wrapper, `/var/lib/azazel/remote` and
`/var/lib/azazel/run/remote`, the `azremote` account and group, a grant
marker, a running cgroup, and (live, from the installer) a unit systemd still
holds. `packaging/install.sh` refuses to install over it and the activation
pass reports the node unhealthy (`retired_remote_inference`). The operator
retires it by hand
([operations](../operations.md#retiring-a-pre-first-light-remote-inference-install)).
Neither removes anything, and the opt-in records are never residue.

## Restoring it

Not without a new owner decision. A restoration would be a new design against
the first-light baseline, reviewed as such: its own ADR, its own account and
egress exception, a commissioned Provider Registry, and a route model and
status read model that show it. Copying the archived code back is not a
restoration.
