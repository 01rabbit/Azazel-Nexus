# #481 review: real-process suite and repeated full runs (container, 2026-12-02)

Container and CI evidence for the review of
[#481](https://github.com/01rabbit/Azazel-Nexus/pull/481) (ADR-0013). Not
hardware evidence and not a run on the pilot machine. Nothing here is
*verified* on target hardware.

## 1. Real-process suite with the pinned wheels and the unmodified harness

- Source: commit `1af1bde85f596d50e4bf8365800ddabc662f8a7d`, a clean
  detached worktree; the harness checks `NEXUS_EXPECTED_HEAD`. The commit
  that adds this record changes this file only. The run is repeated on the
  PR head after it, and its log digest is posted on the pull request.
- Harness: `tests/real_process/run-container.sh` from that commit, run
  **unchanged** (sha256 `9c223ad5d8677c4e0aaba3df8735bf74eb7f96da454d49d6f2acf40a5f7bbb86`),
  including its first block, which refuses any wheel whose sha256 differs
  from the locks.
- Wheels: rebuilt from the pinned sources (MIO
  `4511f1fcb4618a9675bc33abceeb606a60349583` with `SOURCE_DATE_EPOCH`
  `1794147123`; Fabric tag `v0.10.0` = `397fcce7a87ca7ab1a5e84bc196c44d70c404907`)
  with `tools/build_wheelhouse.py`'s builder functions and the hash-pinned
  backend. Both reproduce the locks bit for bit:

  | Wheel | sha256 (= lock) |
  | --- | --- |
  | `azazel_mio-0.1.0.dev20261108+gitguidance8-py3-none-any.whl` | `9268474f1504d709b489fc3bd697ca62f7d867da7f1cd5bb586459272ff47188` |
  | `azazel_fabric-0.10.0-py3-none-any.whl` | `b22356fd672cd60471606d3a7b73ccdba99091e680fedd854381a29d76e21424` |

  A first rebuild on the same host did **not** reproduce them. The cause:
  the host's Python resolves `libz.so.1` to zlib-ng's compatibility library,
  whose deflate output differs from classic zlib's, so the wheel archives
  differ byte for byte while their contents do not. Preloading the
  distribution's classic zlib (1.3) into the build subprocesses reproduced
  both digests. The wheelhouse builder does not pin the zlib implementation;
  a builder whose Python uses zlib-ng will not reproduce the locks.
- Other dependencies: a PyPI wheelhouse for Python 3.12 (31 wheels).
- Image: built locally from the build host's own filesystem (Ubuntu 24.04
  userland, x86_64, Python 3.12.3 in a clean venv), because no container
  registry was reachable from the build host. It is **not** the cached
  Linux arm64 Python 3.12 image `run-docker.sh` documents, and the container
  was started with `docker run` directly, with `run-docker.sh`'s flags but
  without its `--platform linux/arm64`, Docker context and suite lock.
- Container: `--network=none`, `--user 0:0`, `--cap-drop=ALL` plus `CHOWN
  SETUID SETGID DAC_OVERRIDE KILL`, 2 CPUs, 3 GiB, 192 pids, every source and
  wheel mount read-only.
- Result: exit **0**. The harness printed
  `verified MIO wheel digest against both Debian locks` and
  `verified Fabric 0.10.0 wheel digest`; the focused phase (the unit files the
  harness names and `tests/real_process/test_mio_process_integration.py`,
  real accounts and `SO_PEERCRED`, the production `knowledge_lited`,
  `mio_locald`, `mio_entryd`, `edge_intaked` and `incident_explaind` mains):
  **554 passed**, none skipped; the degraded phase with the MIO package
  removed: **4 passed**. Log sha256
  `f3aa4ba6c74e86ef5c47810a3669f99144508f59b74e8b41396e008f54226ffc`.

An earlier run at `1262d09` used non-reproduced wheels and a harness with
the digest gate replaced. It is superseded by this one and is not evidence
for the pinned artifacts.

## 2. I0–I3 install-to-status

The build host could not obtain a Debian 13 image, and the installer refuses
any other platform before its stages, so the I0–I3 path was not run here. It
is CI's job `integration-as-root` (Debian 13 container as root), which
requires each stage from `install files` to `integrated defensive loop` and
the Knowledge Lite stages to report `ok`, and also that the installer refuses
both retired components' residue, keeps the broker's ledger and changes
nothing. Its run on the PR head is the evidence for that path.

## 3. Repeated full runs, and the cause of the parallel-only failures

All runs: `-n 8`, Fabric v0.10.0 installed, alternating the PR side and
`main` (`c91e1b5`). The `main` counts include the tests this PR removes.

Before the fix (PR side at `73724440`):

| Run | PR failed / errors | `main` failed / errors |
| --- | --- | --- |
| 1 | 43 / 4 | 80 / 75 |
| 2 | 43 / 4 | 80 / 75 |
| 3 | 45 / 4 | 80 / 75 |
| 4 | 43 / 4 | — |
| 5 | 45 / 4 | — |

Each run's extra failures on the PR side were different tests
(`test_lifecycle_protocol`, the real offline bundle tests, the runbook
reference checks). Run 5's JUnit record named the cause:
`SyntaxError ... def not_python(:` in a source file.
`tests/unit/test_mutate.py::test_the_live_working_tree_cannot_change_a_result`
rewrote `src/azazel_nexus/route_evidence.py` **in the live checkout** for the
length of a mutation run, and other workers reading or importing the sources
at that moment failed. The test is the same on `main`. Commit `1262d09` makes
it break a clone in `tmp_path` instead.

After the fix (PR side at `1af1bde`, JUnit for every run):

| Run | PR failed / errors | `main` failed / errors |
| --- | --- | --- |
| 1 | 42 / 4 | 80 / 75 |
| 2 | 43 / 4 | 80 / 75 |
| 3 | 43 / 4 | 82 / 75 |

No test failed on the PR side in any run that did not also fail on `main`.
The one case that varied on the PR side,
`test_runtime_bootstrap_device_closure.py::test_device_inventory_bound[512-True]`
(a `TimeoutError`), failed on `main` in all three runs. Every other failure
on the PR side also fails on `main` in every run; why each of those fails in
this container was not investigated here.
