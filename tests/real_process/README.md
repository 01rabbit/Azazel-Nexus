# Isolated M.I.O. process tests

The Knowledge Context process tests (the mTLS client against a real Knowledge
listener, the broker's Linux acceptance and the clock lab pairs) were removed
with the broker on 2026-12-02 ([ADR-0013](../../docs/adr/0013-remove-knowledge-context.md)).
What remains here is the M.I.O. process suite.

`test_mio_process_integration.py` is intentionally outside `tests/unit`: it
needs Linux `SO_PEERCRED`, a root orchestrator only inside a disposable
container, and temporary service accounts. The 500 ms case launches the
production `knowledge_lited` and `mio_entryd` mains (`mio_locald` left with
the local model path, [ADR-0016](../../docs/adr/0016-remove-local-model-path.md)); an
`azexplain` peer sends the public `mio.advise` request through entryd. The
normal-entry case also runs the intake and explainer processes. The intake
fixture supplies observation readiness explicitly. It sends one bounded
producer-shaped alert as `azedge`
through the public `edge-intake` socket, waits for the persisted explanation,
and checks the MIO reply's own fast-assistance Knowledge status and T1110 ref
separately from the explainer's independent Knowledge query and persisted
ref. Both paths use the real shared MIO core and actual Knowledge Lite
daemon. The `synthetic-reader` case uses the producer-shaped fixture admitted
by the shared reader and re-signed with the suite's test key. The
`knowledge-builder` case instead commissions the checked-in
`tests/fixtures/knowledge-lite-real/` archive, generated with the unmodified
`build-lite` CLI from Knowledge main at 09d234cd and signed by an ephemeral lab
key whose seed is discarded. That archive crosses the real LiteImport and
auditd boundaries. In that case, the MIO fast-assistance Knowledge outcome must
be `not_queried`; a `timeout` fails the case. Neither data source is live
upstream producer, authenticity, or full-node interoperability proof. This
does not claim that Edge's dirty MIO adapter uses Knowledge. No product
principal rules or model admission are changed.

The standard `nexus-main-run.sh` unit command does not select this test. Run
the focused process suite under the suite lock with a cached Linux arm64
Python 3.12 image and a compatible offline wheelhouse. The committed
`run-docker.sh` accepts the source checkout, wheel, wheelhouse, suite lock,
image, and Docker context through environment variables:

```sh
NEXUS_SRC=/path/to/nexus-shared-mio-adapter \
NEXUS_EXPECTED_HEAD=<full-40-character-commit> \
MIO_WHEEL_DIR=/path/to/directory/with/verified-wheel \
FABRIC_WHEEL_DIR=/path/to/directory/with/fabric-v0.10.0-wheel \
WHEELHOUSE=/path/to/offline/linux-arm64-py312-wheelhouse \
SUITE_LOCK=/path/to/suite-lock.sh \
IMAGE=sha256:cached-linux-arm64-python312-image \
DOCKER_CONTEXT=colima-rosetta SUITE_CONTEXT=rosetta \
  bash "$NEXUS_SRC/tests/real_process/run-docker.sh"
```

The repository includes a maintained `suite-lock.sh` for Linux with
util-linux `flock`. Set `SUITE_LOCK` to that file and give all jobs sharing a
Docker host the same `SUITE_CONTEXT` and `NEXUS_SUITE_LOCK_DIR`. If omitted,
the directory is under `XDG_RUNTIME_DIR` or `HOME/.cache`; that default
serializes invocations by the same account. When multiple accounts share the
suite, use a pre-provisioned directory on a filesystem that supports `flock`
and give every account write access to the same lock files. Keep the files
in place while jobs may be using them.

The **ARM64 real-process evidence** workflow is the native GitHub-hosted
path. Run it from Actions for the branch under test. It checks out the
event's exact commit and uses the
`ubuntu-24.04-arm` runner and creates the `nexus-arm64` Docker context, with
`arm64-real-process` as the suite key. It caches the pinned Linux arm64
Python 3.12 image before calling `run-docker.sh`. The input preparation
verifies the test wheelhouse hashes and builds M.I.O. and Fabric from the
pinned sources and build backend. The workflow runs the entire harness and
uploads `run.log` and `metadata.txt` as `arm64-real-process-evidence`. The
metadata includes the exact checkout commit, harness and wheel hashes,
image identity, exit code and raw log hash. Download the artifact with
`gh run download <run-id> --name arm64-real-process-evidence`.

Before starting Docker, the wrapper requires a clean Nexus source tree and
compares the checkout's full HEAD to the supplied commit. The
container runner checks the SHA-256 of the runtime MIO wheel
(`9268474f1504d709b489fc3bd697ca62f7d867da7f1cd5bb586459272ff47188`) and
the Fabric `v0.10.0` tag-source test wheel
(`b22356fd672cd60471606d3a7b73ccdba99091e680fedd854381a29d76e21424`)
before installing offline. The MIO wheel is `azazel_mio-0.1.0.dev20261108+gitguidance8-py3-none-any.whl`; after installation the runner verifies distribution and module origins in site-packages, version, and template `1.9.0`. The Fabric wheel was rebuilt from the exact signed
release source commit; it is a local test artifact, not a published PyPI
wheel. It copies the source mount into a unique `/tmp` directory, provisions
only temporary container identities/groups, runs the MIO process suite, then
removes the shared MIO wheel and runs the degraded MIO phase. An exit trap removes only directories created for
that run. All source and dependency mounts are read-only; the test container
is removed after the run. Suite phases, including the no-wheel phase, are in
`run-container.sh`.

The entry-alone case starts only `mio_entryd` and sends one ordinary
`mio.advise` request as `azexplain`. The reply
must either carry the shared core's result (which queries no Knowledge) or the
explicit `dependency_unavailable` degradation when the MIO package is absent.
It is not model admission, and it does not change the route.

The tests use lab-only signing keys; the real-producer phase imports the
checked-in signed bundle unchanged, retaining its empty T1110 summary.
Separate synthetic producer-shaped rows are admitted with the suite test key.

For the `synthetic-reader` case, Knowledge data is the producer-shaped fixture
re-signed with the suite's test key and given a test-only description so the
shared core can project the advisory. For the `knowledge-builder` case, the
data is the real `build-lite` output described above. Those Lite cases do not
prove live producer authentication. No model is admitted or invoked; it is
not admission or HG evidence.
