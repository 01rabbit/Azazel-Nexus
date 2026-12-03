# PR4 (local model path removal): real-process suite, full suites and older-build state (container, 2026-12-03)

Container evidence for PR4 of the first-light clean-up
([ADR-0016](../adr/0016-remove-local-model-path.md)). Not hardware evidence
and not a run on the pilot machine. Nothing here is *verified* on target
hardware.

## 1. Real-process suite with the pinned wheels

Run again on the head after the owner's review (#490, P2-2): the first run
covered `5345b5e` only, and later commits changed the harness stages, the
tests and the display of older records.

- Source: commit `b158e4f`, a clean detached worktree; the harness checks
  `NEXUS_EXPECTED_HEAD`. The commit that adds this record changes this file
  only.
- Harness: `tests/real_process/run-container.sh` of that commit (sha256
  `06ad58c6ae1e71a00afd1bb59dc27be868ea19fb4999b38d766638567eef3a3e`, the
  same as at `5345b5e`). It changed in this pull request: the locald account
  `azmio` and the `azmission-read` group it alone used are no longer created.
  Its digest gate is unchanged and ran.
- Wheels: the rebuilds that reproduce the locks bit for bit (M.I.O.
  `9268474f1504d709b489fc3bd697ca62f7d867da7f1cd5bb586459272ff47188`, Fabric
  `b22356fd672cd60471606d3a7b73ccdba99091e680fedd854381a29d76e21424`).
- Image and container: the local x86_64 image, without `run-docker.sh`'s
  `--platform linux/arm64` (#482 tracks the formal run), with its mounts,
  capabilities and limits. The image's system Python refuses `pip install`
  (PEP 668), so the harness ran in a fresh venv created in the container;
  nothing else differs.
- Result: exit **0**; `verified MIO wheel digest against both Debian locks`,
  `verified Fabric 0.10.0 wheel digest`; focused phase **512 passed**, none
  skipped; degraded phase **4 passed**. Log sha256
  `2bc90993434f3991005027ebd5f9e0e3fbc526dbc5876afb7c1b74f55df4ccd9`.
- The earlier run at `5345b5e` had the same result (log sha256
  `b45f4a5e9ccf35ab5c8707f04c07e2c310620cb2fc8ef1dfe8b16dadec327749`).

The suite no longer starts locald. Its normal-entry case drops the step that
asked the fast assessment for a Knowledge Lite claim through locald's lookup:
that consumer left with locald, and Knowledge Lite reaches the record through
the explainer's own query, which the case still checks.

## 2. Full suites

`PYTHONPATH=src:runtime/src:tests/unit:. python3 -m pytest -p no:cacheprovider -p no:randomly -n 8 -rfE tests/unit`,
in the container image with the pinned M.I.O. and Fabric installed, both
trees clean, one after the other.

| | `main` `6d0acdf` | this head `b158e4f` |
| --- | --- | --- |
| result | 31 failed, 16373 passed, 63 skipped | 18 failed, 14632 passed, 57 skipped |

Every failure at this head but one also fails at `main` in the same run. The
one, `test_runtime_bootstrap_device_closure.py::test_device_inventory_bound[512-True]`,
raised `TimeoutError` under the parallel load; this pull request does not
touch it or the code it runs, and it passed three times out of three alone
on each tree. The others need a real Debian host, systemd or an install
profile (the installer-executing tests), IPv6 in the container, or the
fault-injection environment of `test_w467_audit_unavailable.py`. `main`'s
count differs from the first record (20 failed): this time its locald
supervisor tests and the two locald cases of `test_w467_audit_unavailable.py`
also timed out, and those tests left with locald. The passed count is lower
because the removed code's tests went with it.

### Tests removed after the first run

Between `5345b5e` and `b885cbb` four test-side files changed, with 104 lines
deleted. Every deleted test exercised a removed feature; none covered
anything this build still has.

- `tests/unit/test_ui_read_leaves.py`: R389-04 and R389-06, the operator
  view's model-store catalog rows (`_store`, `_catalog_row`, the five catalog
  states and "status never opens an installed artifact"). They built a model
  store with `model_catalog` and `model_import`, both removed with the model
  store; the operator view reads no model store any more. They run only as a
  non-root user, so the root container run had skipped them and CI found
  them.
- `tests/unit/test_mutate.py`: retargeted, not removed. Its mutation fixture
  pointed at `route_evidence.py`, which this pull request removed; it now
  points at `routing.py`.
- `tests/unit/test_e2e_harness.py`: renamed, not removed. The activation
  stage test kept its body; its name described locald being withheld.
- `tools/e2e_stages.py`: the availability record carries no refusal text
  since ADR-0016, so the stage asserts its absence instead of its content.

### The review's display change

`b158e4f` hides an older build's local-route answers in `status`, the UI and
every handoff principal. `tests/unit/test_pre_pr4_explanations.py` checks it
against explanation records and a recent snapshot that `6d0acdf` wrote with
its own reader and writer (`tests/fixtures/pre-pr4-mio/explanations.jsonl`,
`recent.json`, `generate_explanations.py`): root and operator through the
ledger, the UI and every principal through the recent fallback, the status
text and read model, and the UI view. The ledger keeps its bytes.

## 3. State written by the build before PR4

`tests/fixtures/pre-pr4-mio/root` was written by `6d0acdf`, by its own entry
service, router and snapshot writer, on a fixed clock (`generate.py` next to
it): two advice requests that selected the local route (admitted and
predicted), attempted it, recorded the refused attempt and the fallback, and
ended in the handoff after one AI attempt; and entryd's snapshot
(`mio-status/v2`). `tests/unit/test_pre_pr4_records.py` reads it with this
build: status and `/api/view` for the operator and the UI copy show none of
the local route's records; a restart, a request and a second restart only
append, contact no provider and keep the chain.
`tests/unit/test_pr4_versions.py` runs the UI reader of `6d0acdf`, kept
verbatim in `tests/fixtures/pre-pr4-readers/`, and checks that it refuses
`status-view/3` and shows the `operator-view/3` section as pending.
