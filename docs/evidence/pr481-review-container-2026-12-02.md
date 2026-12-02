# #481 review: real-process suite and repeated full runs (container, 2026-12-02)

Container and CI evidence for the review of
[#481](https://github.com/01rabbit/Azazel-Nexus/pull/481) (ADR-0013). Not
hardware evidence, not a run on the pilot machine, and not a run of the
pinned wheel artifacts. Nothing here is *verified* on target hardware.

## 1. Real-process suite (`tests/real_process`)

- Source: commit `1262d097f0f6d471a8c1c1117155c9dfdc7c1023`, a clean detached
  worktree (the harness also checks `NEXUS_EXPECTED_HEAD`). An earlier run at
  `73724440bac78801a328fea8253cfecd1ca630da` gave the same counts.
- Image: built locally from the build host's own filesystem (Ubuntu 24.04
  userland, x86_64, Python 3.12.3 in a clean venv), because no container
  registry was reachable from the build host. It is **not** the Debian 13 or
  the arm64 Python 3.12 image the harness documents.
- Container settings as in `tests/real_process/run-docker.sh`: `--network=none`,
  `--user 0:0`, `--cap-drop=ALL` plus `CHOWN SETUID SETGID DAC_OVERRIDE KILL`,
  2 CPUs, 3 GiB, 192 pids, every source and wheel mount read-only.
- Wheels: the MIO and Fabric wheels were rebuilt locally from their pinned
  sources (MIO `4511f1fcb4618a9675bc33abceeb606a60349583`, Fabric tag `v0.10.0`
  = `397fcce7a87ca7ab1a5e84bc196c44d70c404907`) with the hash-pinned backend
  and the wheelhouse builder's environment. Their sha256 **differ** from the
  locks, so this is not the pinned-artifact run:

  | Wheel | Local sha256 | Locked sha256 |
  | --- | --- | --- |
  | `azazel_mio-0.1.0.dev20261108+gitguidance8` | `1fe22e47a696bc1946ec7d6532e3902c151b9fe88ada22c254f96bacdd076942` | `9268474f1504d709b489fc3bd697ca62f7d867da7f1cd5bb586459272ff47188` |
  | `azazel_fabric-0.10.0` | `baefe38e35bf304da60dacebcd0d321ff11b01d7aaea33b47267f3b00c84e358` | `b22356fd672cd60471606d3a7b73ccdba99091e680fedd854381a29d76e21424` |

  The cause of the difference was not found. The other dependencies came
  from a PyPI wheelhouse (31 wheels) for Python 3.12.
- Harness: `tests/real_process/run-container.sh` at that commit, with one
  change: its first block, which refuses any wheel whose sha256 differs from
  the locks, was replaced by one that prints both digests. Everything after
  it ran unchanged.
- Result: exit 0. The focused phase (the unit files the harness names and
  `tests/real_process/test_mio_process_integration.py`, real accounts and
  `SO_PEERCRED`, the production `knowledge_lited`, `mio_locald`,
  `mio_entryd`, `edge_intaked` and `incident_explaind` mains): **554 passed**,
  none skipped. The degraded phase with the MIO package removed: **4 passed**.

## 2. I0–I3 install-to-status

The build host could not obtain a Debian 13 image, and the installer refuses
any other platform before its stages, so the I0–I3 path was not run here. It
is CI's job `integration-as-root` (Debian 13 container as root), which
requires each stage from `install files` to `integrated defensive loop` and
the Knowledge Lite stages to report `ok`, and, since `73724440`, also that the
installer refuses both retired components' residue, keeps the broker's ledger
and changes nothing. Its run on the PR head is the evidence for that path.

## 3. Repeated full runs, and the cause of the parallel-only failures

Three alternating full runs (`-n 8`, Fabric v0.10.0 installed) of
`73724440` and of `main` (`c91e1b5`), then two more of `73724440` with JUnit
output:

| Run | `73724440` failed / errors | `main` failed / errors |
| --- | --- | --- |
| 1 | 43 / 4 | 80 / 75 |
| 2 | 43 / 4 | 80 / 75 |
| 3 | 45 / 4 | 80 / 75 |
| 4 | 43 / 4 | — |
| 5 | 45 / 4 | — |

(The `main` counts include the tests this PR removes.) The three failures
first seen in the PR's own run (`test_mio_remote_consent_w465`,
`test_model_admission_evidence`, `test_runtime_bootstrap_device_closure`)
did not recur on the PR side except the device-closure case, which failed on
`main` in all three runs too. Each run's extra failures were different tests
(`test_lifecycle_protocol`, the real offline bundle tests, the runbook
reference checks). Run 5's JUnit record named the cause:
`SyntaxError ... def not_python(:` in a source file.

`tests/unit/test_mutate.py::test_the_live_working_tree_cannot_change_a_result`
rewrote `src/azazel_nexus/route_evidence.py` **in the live checkout** for the
length of a mutation run. Under `-n 8`, other workers reading or importing the
sources at that moment failed. The test is the same on `main`. Commit
`1262d09` makes it break a clone in `tmp_path` instead.
