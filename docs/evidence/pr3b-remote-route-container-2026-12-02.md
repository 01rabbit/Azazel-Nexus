# PR3b (remote candidate removal): real-process suite, full suites and older-build state (container, 2026-12-02)

Container evidence for PR3b of the first-light clean-up
([ADR-0014](../adr/0014-remove-remote-inference.md#pr3b-the-remote-candidate)).
Not hardware evidence and not a run on the pilot machine. Nothing here is
*verified* on target hardware.

## 1. Real-process suite with the pinned wheels and the unmodified harness

The procedure of the PR3 record
([PR3](pr3-remote-inference-container-2026-12-02.md#1-real-process-suite-with-the-pinned-wheels-and-the-unmodified-harness)).

- Source: commit `94eb253`, a clean detached worktree; the harness checks
  `NEXUS_EXPECTED_HEAD`. The commit that adds this record changes this file
  only; the run is repeated on it, and its log digest is posted on the pull
  request.
- Harness: `tests/real_process/run-container.sh`, run **unchanged** (sha256
  `9c223ad5d8677c4e0aaba3df8735bf74eb7f96da454d49d6f2acf40a5f7bbb86`, the
  same file as at PR3), including its digest gate.
- Wheels: the rebuilds that reproduce the locks bit for bit (M.I.O.
  `9268474f1504d709b489fc3bd697ca62f7d867da7f1cd5bb586459272ff47188`, Fabric
  `b22356fd672cd60471606d3a7b73ccdba99091e680fedd854381a29d76e21424`).
- Image and container: as before (local x86_64 image, `run-docker.sh`'s flags
  without its `--platform linux/arm64`; #482 tracks the formal run).
- Result: exit **0**; `verified MIO wheel digest against both Debian locks`,
  `verified Fabric 0.10.0 wheel digest`; focused phase **537 passed**, none
  skipped; degraded phase **4 passed**. Log sha256
  `5fc36b33be1e0cef11245b6bf60b8e5de79e38f32cd154106d79e8c79063dcd0`.

## 2. Full suites

`PYTHONPATH=src:runtime/src:tests/unit:. python3 -m pytest -q -p no:cacheprovider -n 8 tests/unit`
(`-n 6` in the M.I.O. image), both trees as clean `git worktree`s.

| Environment | `main` `fbd6d87` | this head |
| --- | --- | --- |
| plain container (no M.I.O.) | 37 failed, 16333 passed, 49 skipped | 38 failed, 16264 passed, 49 skipped |
| container image with the pinned M.I.O. and Fabric installed | 31 failed, 16426 passed, 63 skipped | 31 failed, 16358 passed, 63 skipped |

In the M.I.O. image no test fails at this head that passes at `main`. In the
plain container the one extra failure is
`test_runtime_bootstrap_device_closure.py::test_device_inventory_bound[512-True]`,
a timing-bounded inspector case that fails under parallel load on `main` too
(recorded in the [#481 record](pr481-review-container-2026-12-02.md)) and
passes when its file runs alone, on both trees. The remaining failures need a
real Debian host, systemd or `dbus_next`, or differ by host (the two
Edge-package golden scenes outside the pinned image), and fail on both. The
passed count is lower because the remote tests went with the code.

The CI core gate (the "CORE path is standard library only" step) was
extracted from `.github/workflows/ci.yml` and run with an interpreter that
has no site packages: it passes at this head. (On a host with Fabric
installed it fails at `main` and at this head alike, as it expects no
Fabric.)

## 3. State written by the build before PR3b

`tests/fixtures/pre-pr3b-mio/root` was written by `fbd6d87`, by its own
entry service, router and snapshot writer, on a fixed clock: `mio.entry.started`,
a capability transition, two route requests (the local route turning
`not_admitted` between them), and entryd's operator snapshot with the UI's
copy. Its capability records and snapshot carry `trust: not-checked`,
`topology: no_verified_egress` and `health.remote: unavailable`; its
availability rows carry `remote: remote_unavailable` and
`remote_trust: unchecked`; its selections list `remote` as excluded with the
removed-transport reason. `generate.py` beside it is the script, and the test
pins each file's sha256.

`tests/unit/test_pre_pr3b_records.py`, at this head:

- before entryd restarts, `status --json` and `status` (operator and UI
  snapshot readers) and `/api/view` read the old ledger record and the old
  snapshot; the M.I.O. reading and the snapshot show `profile`, `resource`
  and `health.local` only, and none of `remote`, `topology`,
  `no_verified_egress`, `remote_unavailable`, `remote_trust` or
  `remote_removed` appears anywhere in the output;
- entryd restarts on the ledger and restores the old record as written; the
  snapshot it would write shows no remote dimension; its first sample is
  recorded as one change in this build's shape; a request and a second
  restart follow; the ledger's old bytes are a prefix of the new, the chain
  verifies, and no new row names the remote route or a topology;
- `status` after the restart reads this build's record.

`tests/unit/test_pre_pr3_records.py` (the PR3 fixtures, written by
`bd70a5a`) still passes, with its expectations moved to this build: no remote
argument reaches the router, no recorded selection names a remote candidate,
the reading has local health only, and the operator view has no remote
opt-in operation.

## 4. Regenerated pins

- Status golden text (`tests/fixtures/status-view/`, all 10 scenes),
  regenerated in the pinned M.I.O. image: the only lines that change are the
  lost capabilities (no `remote_cognition`), the `Remote M.I.O.` module row,
  and the cognition row (no "remote M.I.O. disabled", no topology reason).
- Shared vectors: only `mio.route` (`9d9b54f2…`) and `status.read_model`
  (`c763b137…`) changed; both carry a new history entry. `--show` was
  compared with `main` in the same image: for `status.read_model` the
  differences are the removed remote entries and the positions of the list
  entries after them.
- Handoff pins and `docs/examples/handoff/`: only the `remote_route` note
  left `handoff.json`; the pinned digests and the manifest follow it.
