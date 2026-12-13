# ADR-0020 · Resource telemetry read at status time

**Accepted** by the owner on 2026-12-09 for
[#523](https://github.com/01rabbit/Azazel-Nexus/issues/523) (UI-04), after the
design and its [security review](../dominion/resource-telemetry-review.md).
The acceptance check on the pilot is recorded [below](#acceptance-check-on-the-pilot).

## Context

The SUSTAINMENT screen ([ADR-0019](0019-dominion-operator-console.md)) shows
power, CPU and memory pressure, I/O pressure and temperature as NOT MEASURED:
the status read model does not carry them. [Operational sustainment](../operational-sustainment.md)
asks for resource constraints to be observed separately from service outcomes,
with unknowns explicit and no invented thresholds or forecasts, and forbids a
parallel telemetry system or a sustainment daemon by default.

What the pilot machine exposes was read on 2026-12-09 as an unprivileged account,
read-only (kernel 6.12, Debian 13, systemd 257). Results and per-source read
cost are in the [review](../dominion/resource-telemetry-review.md#what-the-pilot-exposes).

## Decision

1. **No new daemon, account, timer, leaf, socket or privilege.** The status
   read model gains one section, `resources`, measured when `status` runs,
   as `storage` is (`source.kind: "host_files_at_read"`, `observed_at`).
   The UI reads it through the existing `--snapshot-reader ui` path inside the
   existing `azazel-ui.service` sandbox. `/api/view` is already cached for 2 s
   (`VIEW_CACHE_S`), which bounds the read rate.
2. **Sources, all world-readable and cheap on the pilot:**
   * `/proc/pressure/{cpu,memory,io}`: `some`/`full` avg10, avg60, avg300 and
     `total`, copied as numbers. Read only; the collector never writes to these
     files (writing registers a trigger).
   * `/proc/meminfo`: `MemTotal`, `MemAvailable`, `SwapTotal`, `SwapFree`.
   * `/proc/loadavg`: the three averages (context, not utilisation).
   * `/sys/class/power_supply/*`: for `type` Mains, `online`; for `type`
     Battery, `status` (carried as `charge_state`), `capacity`, `capacity_level`, `energy_now`,
     `energy_full`, `power_now`, `voltage_now`. **Never** `serial_number`,
     `model_name` or `manufacturer` (inventory confidentiality §6). Supplies
     are keyed by kind and index, not by name.
   * `/sys/class/thermal/thermal_zone*` whose `type` is `x86_pkg_temp`, and
     `/sys/devices/system/cpu/cpu*/thermal_throttle/{core,package}_throttle_count`.
3. **Not read:** ACPI thermal zones (about 29 ms per round on the pilot, which
   queries the embedded controller), RAPL `energy_uj` (root-only since
   CVE-2020-8694; reading it would need a privilege this design refuses),
   cgroup files of other units, `/proc/<pid>`.
4. **Each value carries its own state** (`observed` with `age_s`, or `unknown`
   with a fixed reason: `absent`, `permission_denied`, `unparsable`,
   `not_reported`). A missing value is never 0. `power_now = 0` while `AC
   online = 1` is reported as read, with the note that a battery not
   discharging reports 0, not as "no consumption".
5. **No derived judgement.** No threshold, score, remaining time or "healthy"
   word. CPU utilisation needs two samples and is not computed; PSI `some`
   is the stall signal. A conditional endurance estimate (UI-05) is a separate
   decision that needs measured discharge under a declared workload.
6. **Display:** the SUSTAINMENT gauges replace NOT MEASURED with the read
   values and their age; a source that is unknown stays NOT MEASURED with its
   reason.

## Consequences

* The section is additive under ADR-0007 D6: the schema stays
  `status-view/4`, a reader that does not know `resources` ignores it, and a
  read model without it is `pending` (`section_absent_from_read_model`) on the
  page, which then shows NOT MEASURED. The golden texts gain one line.
* The added cost is bounded by measurement (review §budget) and must be
  re-measured inside the UI sandbox on the pilot before acceptance.
* First Light is unchanged; HG-05's definition of the Core reserve is
  unchanged; nothing here feeds Edge or any decision.

## Acceptance criteria

Golden texts for present, absent and unreadable sources; a fixture without
`resources` still renders NOT MEASURED; on the pilot, the UI unit reads every
listed source under its sandbox (or reports `permission_denied`), and the
measured cost of one `status` run stays within the review's budget.

## Acceptance check on the pilot

2026-12-09 15:38 JST, the pilot machine (kernel 6.12, Debian 13, systemd 257), the owner
typing sudo. The reader (`azazel_nexus.host_resources`, as committed with the
implementation) ran under `systemd-run` as `azui` with the 23 sandbox
properties of the installed `azazel-ui.service` (`ProtectSystem=strict`,
`ProtectKernelTunables=yes`, `ProtectProc=invisible`, `PrivateDevices=yes`,
`PrivateNetwork=yes`, the system-call filter and the rest), 50 rounds:

| | Result |
| --- | --- |
| Sources | every group `measured`: PSI cpu, memory and io; meminfo; loadavg; one Mains supply; one battery with every listed attribute; one `x86_pkg_temp` zone; throttle counters of 4 CPUs. None `permission_denied`. |
| Cost per read | wall median 2.53 ms (p90 3.06 ms), CPU median 1.91 ms |
| Budget | wall ≤ 5 ms: met. CPU ≤ 2 ms: met, with little margin (Python's own cost per call is most of it) |

The same reader outside the sandbox, as `rabbit`, gave the same states and
2.42 ms wall, 1.89 ms CPU. This is a single run on an idle node on AC power.
It does not measure the cost inside a full `status` run of the installed
build, which is pinned (`a4f2249`) and was not changed; that is measured when
a build with this section is installed.

## Amendment: colour thresholds (owner, 2026-12-09)

Decision 5 ("no threshold") is amended by the owner for the field view. The
values are shown as read, as before, and are coloured by these rules:

| Value | Red | Yellow | Green |
| --- | --- | --- | --- |
| Battery charge, state-storage free share, memory available share | under 30% | under 60% | 60% or more |
| CPU, memory and I/O pressure, read as headroom (100% − PSI `some` avg60) | under 30% | under 60% | 60% or more |
| CPU package temperature | at or above the CPU's own `crit` | at or above its own `high`, or any thermal throttle since boot | below `high` and no throttle |

A value that was not read stays grey (unknown); a temperature with no limit
reported by the hardware is coloured only by the throttle count.

**Amendment (owner, 2026-12-13): memory is coloured by its pressure.** The bar
for the memory available share still shows the share. It takes the colour of
the memory pressure headroom (100% − PSI `some` avg60) under the thresholds
above. If the pressure was not read, the bar is grey. Linux keeps free memory
busy as cache, so a share of 50% on the 8 GiB pilot (about 4 GiB available)
showed yellow without any shortage, and the pressure is what shows that
processes are waiting for memory. The sustain verdict lists the memory pressure
as its sign and not the free share, so one shortage is not counted twice.

The temperature rule uses the limits the CPU reports itself (the `coretemp`
hwmon `temp*_max` and `temp*_crit`, which `sensors` shows as `high` and `crit`),
not a number chosen for this tool: on the pilot both are 100 °C. To read them,
the `thermal` group gains `high_celsius` and `crit_celsius` (world-readable,
two more small files). Still not derived: a score, a remaining time, a trend.
