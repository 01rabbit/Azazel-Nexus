# Resource telemetry — investigation and security review (#523 UI-04)

Status: **review of the design accepted** as [ADR-0020](../adr/0020-resource-telemetry-at-read.md)
(owner, 2026-12-09); implemented in `azazel_nexus.host_resources`. Measurements below are from the CF-20 pilot, read on
2026-12-09 by an unprivileged account over SSH, read-only; no sudo, no write,
no setting changed. They are single observations of an idle machine on AC
power, not a benchmark.

## What the pilot exposes

Kernel 6.12 (Debian 13), systemd 257, cgroup v2, 4 CPUs, 8 GiB RAM.

| Source | Present | Mode | Read cost per round (50 rounds, wall / CPU) | Notes |
| --- | --- | --- | --- | --- |
| `/proc/pressure/{cpu,memory,io}` | yes (`irq` absent) | `0666` | 0.08 / 0.08 ms (3 files) | Writable by all: writing registers a PSI trigger. The collector must only read. |
| `/proc/meminfo`, `/proc/stat` | yes | `0444` | 0.08 / 0.08 ms (2 files) | |
| `/sys/class/power_supply` AC (`Mains`) | yes | `0444` | 0.90 / 0.22 ms (`online`) | |
| `/sys/class/power_supply` battery | yes | `0444` | 0.23 / 0.13 ms (4 files) | `status`, `capacity`, `capacity_level`, `energy_now`, `energy_full`, `energy_full_design`, `power_now`, `voltage_now` present. `power_now` read 0 while on AC and not charging. Identity files exist and must not be read. |
| Thermal `x86_pkg_temp` | yes (1 zone) | `0444` | 0.16 / 0.11 ms | |
| Thermal ACPI and platform zones (`acpitz`, `INT3400`, `SEN*`, `B0D4`, `pch_skylake`, `iwlwifi_1`) | yes (10 zones) | `0444` | acpitz 3.1 / 0.8 ms (2); others 29 / 5.6 ms (9) | Too slow for a read path that runs on every view refresh. |
| CPU throttle counters | yes | `0444` | 0.23 / 0.23 ms (8 files) | Counts since boot; 0 at the time of reading. |
| cgroup v2 `system.slice/cpu.pressure` | yes | — | not timed | Per-unit pressure is possible but not proposed (see below). |
| RAPL `energy_uj` | yes | `0400` (root) | not read | Restricted since CVE-2020-8694 (power side channel). |
| `coretemp` hwmon | yes | `0444` | not timed | Overlaps `x86_pkg_temp`; not needed. |

## Budget

Proposed sources together (PSI, meminfo, loadavg, AC, battery, `x86_pkg_temp`,
throttle counters): about 1.6 ms wall and 0.8 ms CPU per round on the pilot,
measured outside the UI sandbox. With the UI's 2-second view cache this is at
most about 0.04 % of one CPU while a page is open and nothing when no page is
open. The budget to verify before acceptance: one `status` run's added wall
time ≤ 5 ms and added CPU ≤ 2 ms on the pilot, inside `azazel-ui.service`.

## Zero Trust review

Lens: Anthropic "Zero Trust for AI Agents" principles as the owner's default
check list, applied to a read-only display path.

| Question | Finding |
| --- | --- |
| New identity, credential or token? | None. Reads run as `azui` inside the existing unit. |
| New privilege or capability? | None. Every proposed file is world-readable. RAPL is excluded because it would need root. |
| New network path or socket? | None. The unit keeps `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`. |
| New write? | None. The PSI files are world-writable; the reader opens them read-only (`open(path, "rb")`) and a regression test will forbid any write mode on these paths. |
| Least agency | The section is display only: not an Edge input, not a decision, no threshold. |
| Isolation | The values describe the host; per-unit cgroup pressure is not read, so no other unit's behaviour is profiled. |
| Confidentiality | Power-supply identity files (`serial_number`, `model_name`, `manufacturer`) and interface names are never read. Battery wear (`energy_full` vs `energy_full_design`) is an asset characteristic; proposed to keep `energy_full` only for a ratio of the current charge, not the design value. |
| Side channels | Energy counters (RAPL) excluded. PSI and temperature at 2-second resolution are coarse; PSI is already world-readable on the host. |
| Failure | Each source fails independently to `unknown` with a fixed reason; an exception never reaches the page; a slow source is excluded by design rather than timed out. |
| Audit | No new action to audit. The values appear in `status --json` for the operator on the terminal. |
| Attack, or only friction? | Not a security control; it adds no attack surface beyond reading world-readable host files inside an existing sandbox. |

Confirmed on the pilot (ADR-0020, acceptance check): under the UI unit's
sandbox properties, including `ProtectKernelTunables=yes` and
`ProtectProc=invisible`, every proposed source was readable, and one read cost
2.5 ms wall and 1.9 ms CPU.

## Alternatives considered

| Alternative | Why not proposed |
| --- | --- |
| A resource observer daemon with a timer and a UI read leaf (the NOC pattern) | Adds a unit, an account or leaf, and a schedule; the operational-sustainment decision forbids a parallel telemetry system by default; nothing needs history yet. Reconsider if a trend is required. |
| `systemd-cgtop` or `systemctl show` resource properties | Starts a process or queries the manager from the UI; the UI starts no process and queries no daemon. |
| Prometheus node exporter or similar | New dependency, a listening socket, broader collection than needed. |
| RAPL for power | Root-only; a privileged helper is out of scope for a display path. |

## Not decided here

Endurance or remaining-time estimates (UI-05), history and trends, alert
thresholds. Each needs its own evidence and decision.
