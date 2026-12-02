# #484 review: real-process suite, M.I.O. suites and older-build state (container, 2026-12-02)

Container evidence for the review of
[#484](https://github.com/01rabbit/Azazel-Nexus/pull/484) (PR2b, ADR-0013).
Not hardware evidence and not a run on the pilot machine. Nothing here is
*verified* on target hardware.

## 1. Real-process suite with the pinned wheels and the unmodified harness

The same procedure as for #481
([its record](pr481-review-container-2026-12-02.md#1-real-process-suite-with-the-pinned-wheels-and-the-unmodified-harness)),
on this pull request's head.

- Source: commit `fa7b9fce0bc7a4478ee95e9e818ac87f698124fa`, a clean detached
  worktree; the harness checks `NEXUS_EXPECTED_HEAD`. The commit that adds
  this record changes this file only. The run is repeated on it, and its log
  digest is posted on the pull request.
- Harness: `tests/real_process/run-container.sh` from that commit, run
  **unchanged** (sha256 `9c223ad5d8677c4e0aaba3df8735bf74eb7f96da454d49d6f2acf40a5f7bbb86`,
  the same file as at #481), including its first block, which refuses any
  wheel whose sha256 differs from the locks.
- Wheels: the rebuilds recorded for #481, which reproduce the locks bit for
  bit (MIO `9268474f1504d709b489fc3bd697ca62f7d867da7f1cd5bb586459272ff47188`,
  Fabric `b22356fd672cd60471606d3a7b73ccdba99091e680fedd854381a29d76e21424`),
  and the same Python 3.12 wheelhouse.
- Image and container: the same locally built x86_64 image, started with
  `docker run` and `run-docker.sh`'s flags (`--network=none`, `--user 0:0`,
  `--cap-drop=ALL` plus `CHOWN SETUID SETGID DAC_OVERRIDE KILL`, 2 CPUs,
  3 GiB, 192 pids, every mount read-only), without its `--platform
  linux/arm64`, Docker context and suite lock (#482 tracks the formal run).
- Result: exit **0**. The harness printed
  `verified MIO wheel digest against both Debian locks` and
  `verified Fabric 0.10.0 wheel digest`; focused phase **538 passed**, none
  skipped; degraded phase with the MIO package removed **4 passed**. Log
  sha256 `a05275c61d94367e244e6774e52a53047f8789e63c9c14dc10ce50e198bcb906`.

538 is 16 fewer than #481's 554. The collected counts per file, at `f406276`
and at this head, differ only in two files: `test_incident_explain.py`
148 → 141 and `test_mio_fast_assistance.py` 56 → 47. These are the tests of
the removed Full Node Context projection, technique answer and adapter input,
less the tests this pull request adds in their place.

## 2. The M.I.O.-dependent unit tests

`tests/unit/test_mio_fast_assistance.py` and other files that need the
`azazel_mio` package skip when it is absent. CI's unit jobs do not install
it, so a green CI does not run them. On the first head of this pull request
(`4a621f9`) 14 of them failed with the pinned M.I.O. installed; CI was green.
They are fixed at `fa7b9fc`.

Full suite in the same container image with the pinned M.I.O. and Fabric
wheels installed (`PYTHONPATH=src:runtime/src:tests/unit:. python -m pytest
-q -p no:cacheprovider -n 8 tests`):

| Tree | Result |
| --- | --- |
| `main` `f406276` | 37 failed, 17724 passed, 90 skipped, 1 xfailed |
| `fa7b9fc` | 34 failed, 17472 passed, 81 skipped |

No test fails at `fa7b9fc` that passes at `f406276`. The three that fail
only at `f406276` (`test_mutate.py::test_the_live_working_tree_cannot_change_a_result`
and two in `test_offline_bundle.py`) depend on the checkout being a full
clone; the `main` tree here was a `git worktree`. The remaining failures need
a real Debian host, systemd or `dbus_next` and fail on both.

## 3. State written by the build before PR2b

`tests/fixtures/pre-pr2b-explain/root` was written by `f406276` with the
pinned M.I.O. wheel, in the same image, by its own writers (its
fast-assistance adapter, `read_mio_reply`, `Explainer` and `AuditLedger`):
`generate.py` beside it is the script, run from that checkout. It holds an
explanation record with a received Full Node Context advisory, recent rows
with the old `full_node_context` projection (in the operator and UI copies
and in the checkpoint) and a transition left pending in the checkpoint.

`tests/unit/test_pre_pr2b_records.py` (no M.I.O. needed) pins the fixture's
digests and runs a restart, the replay of the pending transition, a new
transition and a second restart over a copy of it. Then it checks that no
retired key or text reaches the recent rows, the checkpoint, the UI's copies,
`status` (text, JSON, UI reader), `/api/view`, or the handoff package for
`root`, `operator` and `ui`. It also checks that the explanation ledger and
the incident chain were only appended to (old bytes a prefix of the new),
that the chain verifies, that the old records read with the archive reader,
and that the new ones pass the live reader. The same old fast assistance is
accepted by `read_archived_fast_assistance` and refused by
`read_fast_assistance`, `read_delivered`, `read_mio_reply` and
`read_record`.

On the first version of the fix this test found that the explainer loaded
checkpoint rows with the old fields still attached and would write them back
into the next checkpoint and the UI's copies. `restore()` now takes the rows
from the strict reader.

`f406276` could no longer write `full_node_trace` or
`technique_past_reference` (#481 removed their producer). Those two row
fields are covered by rows of the shape the removed writer produced
(`tests/unit/_maximal_rows.py`, the rollback and reader tests), not by its
output.

## 4. I0–I3 install-to-status

Not run here, for the reason given in #481's record (no Debian 13 image on
the build host). CI's `integration-as-root` job on the pull request head is
the evidence for that path.
