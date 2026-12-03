# Native ARM64 real-process run for #482

The [GitHub Actions run](https://github.com/01rabbit/Azazel-Nexus/actions/runs/47038084758/job/144019255179)
completed on 2026-12-03 with exit code **0**. The full phase passed
**512 tests** in 22.07 seconds and the degraded M.I.O. phase passed
**4 tests** in 14.90 seconds. Both pytest summaries reported zero skips.
This is container software integration evidence. Pilot-machine acceptance
is tracked in [#478](https://github.com/01rabbit/Azazel-Nexus/issues/478).

| Input | Run identity |
| --- | --- |
| Source | Clean checkout at `3dcc8ded113b4456b165040eef90be6091572412`, the automation candidate in [#500](https://github.com/01rabbit/Azazel-Nexus/pull/500) |
| Runner | GitHub-hosted `ubuntu-24.04-arm`, native `aarch64` Docker host |
| Cached container image | Linux ARM64 Python 3.12 from `python@sha256:c4aa5ba43fd26d3474002e6cac09b44e1ff61bd25429a727db81c2d3bd502bcd` |
| Docker context and suite key | `nexus-arm64` and `arm64-real-process` |
| Repository suite lock SHA-256 | `83a5841d9e89700f0c042c5e89cbfedbcd62d2207cd4405fb1c66fbcc3670955` |
| ARM64 CPython 3.12 wheelhouse lock SHA-256 | `cf96b019521a6720ed06055b2ceee8614b21b7641293d23144f9ab27a771534f` |
| Unmodified `run-docker.sh` SHA-256 | `a976bfa91c30515e5194adc767d94d930a1a2c47189576ca7cef745ef2958ac5` |
| Unmodified `run-container.sh` SHA-256 | `06ad58c6ae1e71a00afd1bb59dc27be868ea19fb4999b38d766638567eef3a3e` |

The workflow staged an exact root-owned copy of the clean checkout so the
container's `cp -a` could preserve source metadata with the existing
capabilities. It ran `run-docker.sh` through the maintained repository
suite lock with `--pull=never`, `--platform linux/arm64`, and
`--network=none`. The test used the complete suite with read-only source
and wheel mounts. The harness verified both wheels before installing them.

| Wheel | SHA-256 |
| --- | --- |
| `azazel_mio-0.1.0.dev20261108+gitguidance8-py3-none-any.whl` | `9268474f1504d709b489fc3bd697ca62f7d867da7f1cd5bb586459272ff47188` |
| `azazel_fabric-0.10.0-py3-none-any.whl` | `b22356fd672cd60471606d3a7b73ccdba99091e680fedd854381a29d76e21424` |

The [run artifact](https://github.com/01rabbit/Azazel-Nexus/actions/runs/47038084758/artifacts/15687915393)
contains the original `run.log` and `metadata.txt`. The raw log SHA-256
reported by the workflow is
`bb4efd15bd99c2c339286068e4d16fa49f693594087bdb44b8fdad068e59545e`.
The artifact's ZIP SHA-256 reported by GitHub is
`0384b74b07f0c484233947c3ac69d715e74ee3290fb6e8966f43e88ae5e998fd`.
GitHub lists the archive's expiration as 2027-03-03 UTC. See the
[real-process runbook](../../tests/real_process/README.md) to repeat the run.
