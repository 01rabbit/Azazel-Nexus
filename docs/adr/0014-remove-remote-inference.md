# ADR-0014 — Remove the remote inference transport and the remote M.I.O. opt-in

Status: **accepted (2026-12-02), owner decision.** Recorded by PR3 of the
first-light clean-up.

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
