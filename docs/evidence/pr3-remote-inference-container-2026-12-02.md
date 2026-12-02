# PR3 (remote inference removal): real-process suite, M.I.O. suites and older-build state (container, 2026-12-02)

Container evidence for PR3 of the first-light clean-up
([ADR-0014](../adr/0014-remove-remote-inference.md)). Not hardware evidence
and not a run on the pilot machine. Nothing here is *verified* on target
hardware.

## 1. Real-process suite with the pinned wheels and the unmodified harness

The procedure of the #481 and #484 records
([#484](pr484-review-container-2026-12-02.md#1-real-process-suite-with-the-pinned-wheels-and-the-unmodified-harness)).

- Source: commit `fbded9897cd4ac6eaafb56fb1d0d1b8f18a1e19c`, a clean
  detached worktree; the harness checks `NEXUS_EXPECTED_HEAD`. The commit
  that adds this record changes this file only; the run is repeated on it,
  and its log digest is posted on the pull request.
- Harness: `tests/real_process/run-container.sh`, run **unchanged** (sha256
  `9c223ad5d8677c4e0aaba3df8735bf74eb7f96da454d49d6f2acf40a5f7bbb86`, the
  same file as at #481 and #484), including its digest gate.
- Wheels: the rebuilds that reproduce the locks bit for bit (M.I.O.
  `9268474f1504d709b489fc3bd697ca62f7d867da7f1cd5bb586459272ff47188`, Fabric
  `b22356fd672cd60471606d3a7b73ccdba99091e680fedd854381a29d76e21424`).
- Image and container: as before (local x86_64 image, `run-docker.sh`'s
  flags without its `--platform linux/arm64`, Docker context and suite lock;
  #482 tracks the formal run).
- Result: exit **0**; `verified MIO wheel digest against both Debian locks`,
  `verified Fabric 0.10.0 wheel digest`; focused phase **537 passed**, none
  skipped; degraded phase **4 passed**. Log sha256
  `6b4d7b0526a2027d09cda640f78e4234fb3411d6cb0bcb9d8d5688f8d26ec6f1`.

537 is one fewer than #484's 538: the collected counts per file at `main`
(`bd70a5a`) and at this head differ only in `test_runtime_hardening.py`
(70 → 69), the provider-host case of the removed transport.

## 2. Full suites

`PYTHONPATH=src:runtime/src:tests/unit:. python3 -m pytest -q -p no:cacheprovider -n 8 tests`.

| Environment | `main` `bd70a5a` | this head |
| --- | --- | --- |
| plain container (no M.I.O.) | 43 failed, 16703 passed, 68 skipped | 40 failed, 16318 passed, 68 skipped |
| container image with the pinned M.I.O. and Fabric installed | 38 failed, 17467 passed, 82 skipped | 32 failed, 17086 passed, 81 skipped |

In both environments no test fails at this head that passes at `main`. The
failures that are only on `main` are the removed opt-in tests' real-process
cases and, in the M.I.O. image, tests that need a full clone (the `main` tree
was a `git worktree`). The remaining failures need a real Debian host,
systemd or `dbus_next` and fail on both. CI's unit jobs do not install
M.I.O. (#485), so the second row is the evidence for the M.I.O.-dependent
tests.

## 3. State written by the build before PR3

`tests/fixtures/pre-pr3-mio/root` was written by `bd70a5a`, in the same
image, by its own entry service: an operator set the four remote
prerequisites, the grant was confirmed, then withdrawn, then one
prerequisite was set again, around three route requests. The route ledger
holds the `mio.remote.opt_in*` rows inside the chain and the consent store
holds the last record. `generate.py` beside it is the script.

`tests/unit/test_pre_pr3_records.py` (no M.I.O. needed) pins the fixture's
digests, starts this build's entry service on a copy (restart), serves a
route request and starts again, then checks that the old ledger bytes are a
prefix of the new ones and the chain verifies, that no new row is a
`mio.remote.*` row, that the consent store's bytes and file set are
unchanged, that the admission passed to the router never permits remote,
and that `status` (text, JSON, UI reader) and `/api/view` show nothing of
the opt-in history and never offer the old opt-in as given.

## 4. I0–I3 install-to-status

Not run here (no Debian 13 image on the build host). CI's
`integration-as-root` job on the pull request head is the evidence for that
path, and its new step checks that the installer refuses the transport's
residue while leaving the opt-in records in place.

## 5. After the review (two P2)

Commit `31cc0d3827ad542e25f1e0c37fc2978663508423`: the router replaces any
permitting remote admission before selecting, and the pre-PR3 fixture has
three end states (withdrawn and re-set; a grant in force; a withdrawal
committed and not recorded), each with the handoff checked for every
principal.

- Real-process suite, same unmodified harness and wheels: exit **0**; focused
  phase **537 passed**, degraded phase **4 passed**. Log sha256
  `4d5df7908ec80b634356bb90ac78d46c3998270d57976369afc20554858e7e18`.
- Plain container, full suite: no test fails at this head that passes at
  `main`.
- M.I.O. image, full suite: no failure at this head that passes at `main`
  except `tests/unit/test_lifecycle_protocol.py`, which fails under `-n 8` on
  `main` too in the same image (a provider fenced by a previous process, under
  load) and passes alone (19 passed). This change touches no lifecycle,
  supervisor or serve module.
- `9da33a5` (between this record's first version and this section) changed
  only `tests/unit/test_w467_audit_unavailable.py`, which the harness does not
  run; this section's run covers it anyway, at the later head.
