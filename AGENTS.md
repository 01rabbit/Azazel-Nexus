# Instructions for coding agents

This file is for AI coding agents (Claude Code, Codex and the like) and for the
people who brief them. Read it before planning any change. Where it disagrees
with an older document in `docs/`, this file wins; fix the document or say so
in the pull request.

## The one goal right now: first light

Development is narrowed to [first light](docs/first-light.md): run the
integrated loop I0–I3 once on the owner-ratified 8 GiB pilot machine, using only
the product's own procedure.

install → commissioning → activation → observe-only Edge Core → intake →
explanation → `azazel-nexus status` and the UI → audit

Tracking issue: [#478](https://github.com/01rabbit/Azazel-Nexus/issues/478).
The owner requires closure of the [Azazel #83](https://github.com/01rabbit/Azazel/issues/83)
audit and selective adoption gate for the pinned candidate before formal
hardware testing. Follow the
[preparation handoff](docs/first-light-preparation.md#開始ゲートの確認).
After first light the target is a linked loop of M.I.O. advice (including an
on-premises model), Knowledge, Edge and Deception, designed anew
([ADR-0015](docs/adr/0015-after-first-light-linked-loop.md), direction only).
It does not widen first light and does not lift the removal rules below; each
part needs its own design ADR before any code.
Work that this goal does not need is out of scope. Issues outside it were closed
with the `deferred-after-first-light` label; do not reopen or reimplement them
without an explicit request from the owner.

## Execution handoff and post-first-light target

Read [Temporal Advantage execution handoff](docs/temporal-advantage-handoff.md) before selecting work. It maps the active issues, dependencies, parallel design-only work, evidence, and PR handoff. Slow the adversary, accelerate the defender, preserve the mission; do not add features merely for breadth. #511 is the commissioned gateway correction prerequisite to First Light; a passive-only run is not gateway acceptance. After #478, #513 is the minimal First Defense milestone, then #190/ADR-0015 targets the standalone Edge + M.I.O. + Knowledge Lite + Deception Lite loop. Approved on-premises AI is part of the target, not current availability. External full nodes are optional. Parallel design proposals are allowed only as in ADR-0015; no new runtime or removal-rule exception before the corresponding approved ADR and prerequisites. This section does not widen First Light.

## Work selection and handoff for humans and coding agents

Before editing, read the current default branch, applicable AGENTS/CONTRIBUTING, accepted ADRs, active issue and its comments, dependencies and overlapping open PRs. Record the base SHA, issue, owner, scoped files, intended outcome, prerequisites, tests, stop conditions and expected evidence in the issue or PR. Claim a distinct work slice; coordinate if another worker already owns overlapping files. Do not treat an issue as blanket permission to bypass an accepted ADR or deploy on hardware. Where contracts disagree, record the conflict and seek the owning decision; do not silently choose a weaker interpretation.

Implement one bounded purpose per branch/PR. Read neighboring tests and preserve compatibility. Run applicable focused and regression tests, compare failures to baseline, and record exact commands, results, skipped/not-run cases, evidence paths and remaining blockers. Report changed files and dependency state, and give a next worker the next actionable step. A draft or green CI is not proof of hardware or efficacy. Never fabricate measurements, skip gates, disclose hardware identifiers, modify protected branch settings, merge without the required approval, or perform physical/production actions without explicit authorization.

## The rule that is never traded

Azazel-Edge's deterministic arbiter is the only security decision and
enforcement authority. Nexus observes, records, explains and shows. It never
makes a security decision, never enforces one, and never becomes a fallback
authority when Edge is degraded or absent. `CORE`, `LITE` and `FULL` are
capability states, not authority levels. See [CONTRIBUTING](CONTRIBUTING.md).

One owner-accepted exception ([ADR-0028](docs/adr/0028-operator-console-operations.md),
2026-12-12): Nexus may apply bandwidth limits that an operator set for a user
role. Such a limit makes no security decision, is never set or changed by
Nexus itself, is never derived from an alert, and never stands in for Edge.
The operator console's other operations (network roles, re-commissioning,
service restart, access point details) are operator actions through a
least-privilege service, not decisions by Nexus. Add no other.

The same rule decides what Nexus may show and where a record may go:

- Edge itself may still report a redirect decision or a decoy port in its
  events. Nexus shows them as "Edge would …" and acts on nothing.
- The linked loop's records are Fabric records, admitted by
  `loop_protocol` through `fabric_boundary`: unknown classes and versions are
  refused, and no destination is an Edge path.

## Removed: do not rebuild

Deception, the Knowledge Context full-node consumer, remote inference and
the local model path were removed before first light. What went, what
refuses its return, how an older host's residue is handled and which
exceptions the owner has accepted are recorded in
[retired capabilities](docs/development/retired-capabilities.md), which is
the canon for all of it and is in force exactly as this file is. It also
names what is being removed next and must not be extended or depended on.
Read it before proposing anything in those areas.

Two constraints are repeated here, because a unit file gets written without
opening that record:

- No unit may hold `CAP_SYS_ADMIN`, run as root beyond the activation
  controller, or name an AppArmor profile; `ServiceProfile` refuses each.
  The one other root unit is the console re-commissioning helper
  `azazel-recommission@.service`
  ([ADR-0031](docs/adr/0031-console-recommissioning-signing.md) D2, owner
  2026-12-12): one fixed program (`az-recommission-step %i`) whose only
  argument is the instance name, checked against a fixed list of steps; no
  shell, no other program, no `Exec*` line beside `ExecStart`, no
  `[Install]`, no `CAP_SYS_ADMIN` or `CAP_NET_ADMIN`, no internet family,
  and it never writes the systemd tree, the bootstrap overlay, the
  once-claim or the grant markers. Only `azops` may start it, and only
  those instances, by polkit. It holds no signing key. `ServiceProfile`
  pins it whole and still refuses every other root unit; add no third.
- No unit has an internet address family. The one pinned exception is
  `azazel-mio-advised.service`: `AF_INET` only, towards `127.0.0.1`, pinned
  by name in `ServiceProfile` with `IPAddressAllow=localhost` beside
  `IPAddressDeny=any`
  ([ADR-0030](docs/adr/0030-linked-loop-fabric-protocol-mio-advice.md); its
  full terms are in the record). `AF_INET6` is allowed to no unit.

## Working in this repository

- Tests: `PYTHONPATH=src:runtime/src:tests/unit:. python3 -m pytest -q -p no:cacheprovider`
  (add `-n 8` with pytest-xdist). Some tests need a real Debian host, systemd,
  `dbus_next` or a reviewed install profile and fail in a plain container;
  compare against `main` before calling a failure yours.
- Units are rendered, not hand-edited: change `runtime/src/azazel_nexus_runtime/hardening.py`
  and run `tools/render_units.py`.
- The status read model is pinned by golden text in
  `tests/fixtures/status-view/` and by `tests/vectors/digests.json`. When a
  change to it is intended, regenerate both and add a `history` entry to the
  vectors with the reason; never edit an old history entry.
- Documents: run `python3 tools/check_docs_links.py`. Use the status
  vocabulary strictly (*target contract*, *implemented*, *verified*,
  *supported*). Nothing has run on the target hardware yet; do not write as if
  it had.
- Never put a machine's serial number, MAC address, TPM identity or asset ID
  in a document, a test fixture, a commit message or a pull request.
- Every rule in this file, and in each document this file moves rules to, has a
  row in the [rule inventory](docs/development/agents-rule-inventory.md), which
  records what currently refuses a violation of it. Add a rule and add its row;
  `tests/unit/test_agents_rule_inventory.py` refuses a section of any of those
  documents that has no rows.
