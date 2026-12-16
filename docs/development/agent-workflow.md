# Agent workflow

Status: **canon**. How work is selected, claimed, tested and handed over in this
repository. It was part of the root [`AGENTS.md`](../../AGENTS.md) until #626 B
moved it here; the root file keeps the goal, the absolute prohibitions and a
link to this document. Every rule below has a row in the
[rule inventory](agents-rule-inventory.md).

Nothing here is machine-held except the last three items: these are procedures,
and a procedure is kept by whoever reads it. That is the cost of moving them out
of the file an agent always has open, and the reason the root file still carries
the four prohibitions this document's procedures sit around — an issue is no
permission to bypass an ADR, a contract conflict is recorded rather than
resolved downward, a green CI proves nothing about hardware, and the six nevers.

## Work selection and handoff

Read [Temporal Advantage execution handoff](../temporal-advantage-handoff.md) before selecting work. It maps the active issues, dependencies, parallel design-only work, evidence, and PR handoff.

Before editing, read the current default branch, applicable AGENTS/CONTRIBUTING, accepted ADRs, active issue and its comments, dependencies and overlapping open PRs. Record the base SHA, issue, owner, scoped files, intended outcome, prerequisites, tests, stop conditions and expected evidence in the issue or PR. Claim a distinct work slice; coordinate if another worker already owns overlapping files.

Implement one bounded purpose per branch/PR. Read neighboring tests and preserve compatibility. Run applicable focused and regression tests, compare failures to baseline, and record exact commands, results, skipped/not-run cases, evidence paths and remaining blockers. Report changed files and dependency state, and give a next worker the next actionable step.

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
- Documents: run `python3 tools/check_docs_links.py`.
