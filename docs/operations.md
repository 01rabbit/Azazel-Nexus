# Field Operations Design

## 0. Read-only operator setup guide

Run these from the reviewed Nexus source directory when the guide needs to
print the relative installer command:

```sh
azazel-nexus setup
azazel-nexus setup --next
azazel-nexus setup --json
azazel-nexus setup --next --json
```

Every row contains a step name, `done`, `needed`, `blocked`, or
`not-applicable`, a reason, and a next command or an explicit statement that no action is available. `--next` selects the
first `needed` or `blocked` row. It only prints guidance: even commands naming
`sudo`, publication, recovery, import, or `systemctl` are never executed.
Setup creates no files, audit entries, directories, or service-manager jobs.
Exit 0 means the guide was read, **not** that setup or activation succeeded;
incomplete paired manifest arguments return 2. JSON uses schema
`azazel-nexus/setup/1` with `steps`, `read_only`, `hg05`,
`provider_admission`, `enforcement_readiness`, `lab_host`, and `mio` fields.

The order is installed files → host preflight → commissioning presence →
signed draft review → bootstrap deployment and current-boot selection →
Knowledge Lite store and trust → Mission Pack selection → operator observers
→ provider admission → activation/unit state → integration broker → M.I.O.
configuration. (Fetch commissioning and fetched model candidates left with the
local model path, [ADR-0016](adr/0016-remove-local-model-path.md).) `done` applies only to the fact named in that row. It does not grant
capabilities or certify later steps.
On a LAB HOST, next steps that would be refused by LAB_HOST_MARKER are
reported as unavailable; successful reads remain `done`. The ordered `--next`
guide stops at the first unresolved step even when it is unavailable on a lab host;
use `setup` to inspect later steps. Bootstrap diagnostics distinguish boot-binding mismatch
from missing or unreadable inputs; retained state requires administrator review,
not another invocation of setup. No state is repaired by these displays.

Both setup and status show the recorded M.I.O. ceiling (CORE/LITE/FULL), capability
state and reasons from the latest `mio.capability.transition` (or the `mio.capability.carried` record that opens each daily segment) in the hash-chain consistent route ledger
`/var/lib/azazel/state/mio/route/` (or the pre-migration `route.jsonl`). This is the last recorded observation,
not a live probe or a freshness guarantee. Without readable ledger evidence the
values are unknown; operator commands do not read entryd credentials or infer
LITE/FULL from RAM. The recorded ceiling is not a grant or admission; entryd records CORE when no
profile is selected or its reader fails. Status does not
query systemd, and audit-chain health is unknown without an explicit `--ledger`.

Commissioning status uses a fresh authenticated observation snapshot to report
`verified_observation`. This confirms the signed observation assignment only.
Without that snapshot an operator can see whether the mounted protected store
has unverified signed inputs, a legacy file, or no retained inputs. An
unreadable or unmounted store is `inaccessible`. The UI uses the sanitized
observation snapshot and otherwise reports `not_read` for commissioning.
The UI expires a positive observation when its remaining lifetime runs out,
including while a poll is in flight, and refreshes after a tab becomes visible.
Individual roles stay `role_not_verified` when no verified role map is
available. Edge package readiness and enforcement readiness are separate.

`azazel-nexus status --json` prints the read model the text screen is rendered
from, schema `azazel-nexus/status-view/4` (`src/azazel_nexus/status_view.py`),
instead of the text. It reads exactly what `status` reads, through the same
strict snapshot readers, and is built by allowlist: each section carries a
`status` word, a `reason_code` for anything unknown, unmeasured, refused or
stale, and its `source` (snapshot schema, `written_at` and freshness where a
snapshot is the source). Edge decisions appear only as `would` with
`executed: false`; the execution result is fixed to `none` with reason
`nexus_accepts_observe_only`, because the intake refuses any Edge event that is
not observe-only. A loop component whose snapshot reports `chain_broken` or
`storage_failed` is `degraded`, not `running`, and the M.I.O. reading is
judged against the status clock. The route ledger records transitions only,
so on a stable node the reading stays unchanged for days: how long is shown
as `age_s` and is information, not a verdict. What makes the reading `stale`
is that its writer, entryd, is no longer shown to be alive (`liveness`,
`liveness_evidence_expired`): entryd's operator snapshot (rewritten every
minute) counts when it is fresh against its own 300-second limit and holds
the same reading. Only when that snapshot cannot be read (absent or
refused) does the route ledger's newest capability record (a transition, or
the carried record a day's first write opens a segment with) count instead,
when it is at most two days old (`MIO_OBSERVATION_STALE_S`); an expired
snapshot, or one that holds no record, an uncertain record or another
reading, is not replaced by the ledger (`operator_snapshot_present`).
An observation dated in the future (`observed_at_in_future`), evidence dated
in the future (`liveness_evidence_in_future`), an unreadable time or an
unknown clock stay stale or unknown whatever else is fresh. This is option 1
of the re-review, the default until the owner decides otherwise.
`reason_code` names only the reason that ranks first
(a stale snapshot stays `stale` even when it also reports `chain_broken`), so
always read it together with `conditions`. Interface descriptions, filesystem paths, Edge finding
reasons, exception text and any fixed sentence that names a path are shown on
the terminal only; the read model names each one under `withheld` and carries
a code beside it. Knowledge citations in recent incidents carry the shortened
bundle digest, generation, freshness, lookup instant and dataset citation, and
the Knowledge Lite section carries the verified bundle's facts under `bundle`
(shortened digest, signing key ids, claim counts, nearest expiry; `null` when
no trusted bundle was read); each is checked again, and one outside its shape
or naming a path is withheld. Values are checked against their fixed vocabularies, and an
integer beyond JavaScript's exact range is reported as `too_large`. On a LAB HOST the `LAB HOST` marker goes to
stderr so the JSON stays parseable. Like the text, it is a display: it grants,
admits and activates nothing.

The read model also carries five sections the text screen shows as one line each
(U2 `src/azazel_nexus/operator_snapshots.py`, U3 `src/azazel_nexus/noc_status.py`),
so that an account that is not root reads what root would:

| Section | Source | Leaf (`install.sh`) | Stale after |
| --- | --- | --- | --- |
| `knowledge_status` | `az-knowledge-lited` writes `knowledge.status` as codes and the static claim count (`knowledge-status/v2`; v1 still read) after READY and every 30 s; its `freshness` is as of the write (`content_freshness_evaluated_at`) | `run/knowledge-status`, `2750 azknowledge:azazel-operator` | 150 s |
| `mio_status` | `az-mio-entryd` writes the last **recorded** capability reading (`mio-status/v2`; an older build's `v1` is read until the first rewrite) at start, on each recorded change and every 60 s; the route ledger stays `0700` | `run/mio-status`, `2750 azmioentry:azazel-operator` | 300 s |
| `services` | `azazel-units-observe.timer` runs `az-units-observe` (as `azprobe`, `AF_UNIX` only) every 30 s; it reads `LoadState`/`ActiveState`/`SubState` of the packaged services through a read-only reader, which grant markers this boot's pass wrote, and the pass's summary (`units-status/v3`) | `run/units-status`, `2750 azprobe:azazel-operator` | 120 s |
| `noc` | `azazel-noc-observe.timer` runs `az-noc-observe` (as `aznoc`, `AF_NETLINK AF_UNIX`, `IPAddressDeny=any`) every 60 s: the passive collection of `az-nexus-noc`, projected to counts and codes by ifindex (`noc-status/v1`, [NOC observation](noc-observation.md) §7a) | `run/noc-status`, `2750 aznoc:azazel-operator` | 300 s |
| `storage` | `statvfs` at read time under fixed labels (`state_root`, `audit`, `edge_incidents`, `models`, `mission_data`); no path is reported | none | measured now |
| `resources` | read at read time from world-readable host files: PSI (`/proc/pressure/{cpu,memory,io}`), `/proc/meminfo`, `/proc/loadavg`, AC and battery attributes, the `x86_pkg_temp` zone and the CPU throttle counters ([ADR-0020](adr/0020-resource-telemetry-at-read.md)); supplies by kind and index, no identity file, no ACPI zone, no RAPL; each group `measured` or `unknown` with `absent`, `permission_denied`, `unparsable` or `not_reported` | none | measured now |

Each snapshot is written by temp file and rename (`0640`), refused by its
reader when it is a symlink, not a regular file, oversized, malformed, outside
its fixed vocabulary, or dated more than 5 s ahead; a refused or absent one is
`unavailable`, an old one `stale`, and `freshness` is its own item. A fresh
snapshot never makes a section `running`: each says what it read
(`knowledge_status`: `available` or `degraded` with Knowledge Lite's reason;
`mio_status`: `recorded` or `unknown`; `services`: `read`, `degraded` /
`unit_failed`, or `unknown` / `unit_state_unread`). A stopped daemon therefore
shows as stale, never as its last answer. The writers' leaves are optional writable paths, so
a node upgraded without re-running `install.sh` still starts each daemon and
shows the section as unavailable. The observer and its timer are installed
but neither enabled nor masked: enable the timers with `systemctl enable --now
azazel-units-observe.timer azazel-noc-observe.timer`. No unit requires or binds to the observer, so
stopping it (or the UI that reads these sections) stops nothing else.
`azazel-nexus setup` lists this as the step `operator-observers` (`needed`
with that command until both wants links exist).
Each writer also puts a byte-identical copy of its snapshot (these four, and
the Edge loop's and auditd's) into its own `run/ui-read/<leaf>`, `2750
<writer>:azui`, for the read-only UI's account, which joins no group
([ADR-0007](adr/0007-ui-read-leaves.md)); `status --snapshot-reader ui`
reads those copies. A copy that cannot be written is logged once and never
fails the daemon. Re-run `install.sh` after an upgrade to create the leaves.
The text screen prints one line per operator snapshot and the operator view
(the admission gates, the catalog, what was not read), the same words and
codes as `--json` (L8).
The same read model is what the read-only operator UI shows
([operator-ui.md](operator-ui.md)): `azazel-ui.socket` listens on
`127.0.0.1:8443` once an operator enables it, and `azazel-nexus ui-login`
(operator group) prints its one-use login code. The UI performs no action.

Select M.I.O. CORE / LITE / FULL with `az-nexus-commission proposal-export --operator LABEL`, then obtain the existing separate full-proposal signature/review; entryd uses CORE until that selection verifies.
The whole sequence, including off-host signing with `tools/operator_sign.py`, is
rehearsed step by step in the [commissioning VM rehearsal](hil-runbooks/commissioning-rehearsal.md).
Installation creates `/etc/azazel/mio-profile/` as root:root 0700 even before
commissioning. It holds only the reviewed detached signature (root-owned 0600),
which a successful `proposal-review --operator LABEL` publishes. The proposal
itself carries raw identity and stays in the encrypted
`/etc/azazel/commissioning/`, from which the unit loads its two fixed files;
never copy a proposal, record, draft or protection key into
`/etc/azazel/mio-profile/`. Installation removes the two proposal copies earlier
releases put there ([M.I.O. runtime](mio-runtime.md), #244). The unit
separately loads only the node declaration and the
operator trust store's public enrollment/revocation document. Keep their existing
protected permissions; no access grant to `azmioentry` is needed. Missing node
or trust credentials, a missing signature, a locked commissioning volume, or
an absent optional Fabric extra yield CORE: every credential source has an
`absent` fallback. Credential
copies are 0400 owned by the service user. Restart entryd using the existing
operational procedure after changing any proposal, node declaration or trust
material: a revocation becomes effective at the next entryd restart. Admission
remains closed regardless of the selected ceiling.

The first pass checks for selected runtime entrypoints. Presence alone cannot
complete installed-file verification. Supply an independently reviewed manifest
and its independently obtained pin to reuse the existing selected-file reader:

```sh
azazel-nexus setup --installed-manifest /media/reviewed/installed.json --manifest-digest "$REVIEWED_MANIFEST_DIGEST"
azazel-nexus setup --operator "$ENROLLED_OPERATOR"
```

The manifest options must be paired. Setup never derives a trusted pin from the
installed node. Selected-file matching proves neither dependency closure nor
runtime admission. Without necessary operator-specific inputs the printed
command opens the existing command's help; use its documented commissioning or
pack workflow. `--operator` reuses signed draft review against current assigned
bindings; setup never remembers a prior review or treats a signature's presence
as approval. Full commissioning evidence and authoritative promotion remain
separate. Host preflight uses the existing inventory's A-1 through A-11 missing
codes; operator HIL decisions and the full interactive campaign preflight remain
with `hil-preflight`.

Knowledge Lite is read at `/var/lib/azazel/knowledge` through the library
`lite_import.status_summary`, as used by `knowledge-lited`. Both setup and
status check the pin, revocation policy and revocation list under
`/var/lib/azazel/lite-trust` (prefixed by `AZAZEL_ROOT` when set). Store-local
anchors cannot grant availability. Status renders state, reason code, generation
and freshness from this shared reader. Setup marks only `available` as done,
`no_bundle` as needed, and other results as blocked. A commissioning draft
without a commissioning record also remains needed.
The separate daemon trust pin at `/var/lib/azazel/lite-trust` is read through
`TrustStore`; a readable pin alone does not establish its commissioning binding
or admitted bundle trust.

**Provider admission stays `blocked`: this build has no AI provider**
([ADR-0016](adr/0016-remove-local-model-path.md)). HG-05 is `unmeasured`.
Pack selection and readable trust do not change either. Missing or stale Knowledge Lite does not block the deterministic path.
Unit files and `/dev/null` masks are filesystem observations only. Live unit
state is unobserved; the guide prints `systemctl status` for the operator.
Setup never claims enforcement readiness. Edge retains decision and enforcement
authority. See [Debian installation](debian-live-install.md) for installation
prerequisites and [hardware gates](hardware-gates.md) for HG-05.

### Full-node Knowledge Context (removed)

The full-node Knowledge Context broker, its observation service and the
activation recheck were removed on 2026-12-02
([ADR-0013](adr/0013-remove-knowledge-context.md)). Knowledge Lite is the
knowledge the integrated loop uses. A host installed by an older build may
still carry their units and accounts; see
[Retiring a pre-first-light Knowledge Context install](#retiring-a-pre-first-light-knowledge-context-install).

### Configuring inference

This build has one route, the deterministic handoff, and no inference. Setup
(above) only reports; this section says what an operator can actually set and
where the path stops. Every step marked **hardware only** needs the target
machine and cannot be completed, or counted as evidence, on a VM or container
(see [hardware gates](hardware-gates.md)). Nothing here has been run on
hardware.

| Route | State in this build | What the operator does |
| --- | --- | --- |
| Deterministic | The default and the only route that answers. once started, `az-mio-entryd` routes to `deterministic handoff` and adds the fixed notice; `az-mio-referenced` returns verified playbook text or a reason when none is usable. | Nothing to enable: there is no inference setting. Supply playbooks with the Mission Pack steps below. |
| Local model | Removed ([ADR-0016](adr/0016-remove-local-model-path.md)). There is no fetcher, no model store, no admission and no model host. | None. The `LITE` and `FULL` ceilings do not make a local route appear. |
| Remote provider | Removed ([ADR-0014](adr/0014-remove-remote-inference.md)). There is no transport and no opt-in. | None. The `FULL` ceiling does not make a remote route appear. |

**Deterministic path.** The ceiling (CORE/LITE/FULL) is chosen with
`az-nexus-commission proposal-export --operator LABEL` and the separate
`proposal-review --operator LABEL`, as described above (`proposal-export`
needs an interactive terminal and the protected commissioning inputs, and the
draft is signed off-host before `proposal-review` reads and checks it);
without a verified
selection entryd uses CORE. Playbook text comes from an active Mission Pack:

```sh
azazel-nexus pack inspect MEDIA_DIR
azazel-nexus pack verify MEDIA_DIR
sudo azazel-nexus pack stage MEDIA_DIR --actor LABEL
sudo azazel-nexus pack activate GENERATION --actor LABEL --reason TEXT
```

Each `pack` operation accepts `--dry-run`; `inspect` only reads the media.
With no active pack the selection reports `no_pack` (an unreadable store or
an unavailable reference service gives a different reason), and the handoff
still ends deterministically. **Hardware only** from `verify` on: those
operations read the
commissioned `/etc/azazel/mission-pack.json`, need `/data/azazel/mission-packs`
on encrypted storage, refuse a lab host, and (`stage`, `activate`, `rollback`)
need root unless `--dry-run`. Verification refuses every pack while the Core
reserve is unmeasured (`resource gate: HG-05 Core reserve unmeasured`), so
the target machine is needed to complete them.

**Local model path.** There is none. Model fetching, offline model import,
local model admission and the model host `azazel-mio-locald` were removed on
2026-12-03 ([ADR-0016](adr/0016-remove-local-model-path.md)); the entry
service runs the model-free fast assessment itself. `azazel-nexus setup
--json` keeps `"provider_admission": "blocked"`. A host installed by an older
build may still carry the fetcher, the model host, their accounts, the model
store and the admission store; see
[Retiring a pre-first-light local model path install](#retiring-a-pre-first-light-local-model-path-install).
M.I.O. advice is to be designed anew after first light
([ADR-0015](https://github.com/01rabbit/Azazel-Nexus/pull/489), under review).

**Remote path.** There is none. The remote inference transport, its opt-in
verbs and its consent store were removed on 2026-12-02
([ADR-0014](adr/0014-remove-remote-inference.md)); the entry service never
permits remote. A host that ran an older build is refused until its residue
is retired (see "Retiring a pre-first-light remote inference install" below).

To see what the node currently reports, run `azazel-nexus status` (or
`status --json`; the `azazel-nexus` commands in this section assume
`/opt/azazel-nexus/venv/bin` is on PATH): the M.I.O. section shows the recorded ceiling and its
liveness.

### Checking startup after installation

`packaging/install.sh` starts nothing (it ends with "Operational units are
masked."). Use these checks in order. A run with `--without-service-manager`
prints `SERVICE-MANAGER STAGE NOT EXECUTED`; nothing is masked or enabled
then, and the checks below do not apply.

1. **Unit state before the first reboot.** Two units are enabled and not
   started: `azazel-activated.service` and
   `azazel-edge-probe-preflight.service`. The commissioning, audit and
   watchdog services are masked persistently (the `systemctl mask` lines of
   `install.sh`). The nine grantable units (the loop's audit writer, the
   Edge, explainer, M.I.O. and Knowledge services) are enabled and masked
   for this boot only (`systemctl mask --runtime`,
   [ADR-0025](adr/0025-granted-units-start-after-withholding-boot.md)): from
   the next boot on, each starts only when that boot's activation pass
   writes its grant marker.
   The observer timers and `azazel-ui.socket` are neither enabled nor masked.

   ```sh
   systemctl is-enabled azazel-activated.service azazel-edge-probe-preflight.service
   systemctl is-enabled azazel-mio-entryd.service azazel-knowledge-lited.service azazel-auditd.service
   ```

   The first command prints `enabled` twice; the second prints
   `masked-runtime` for the two grantable units and `masked` for auditd.
   After the first reboot the grantable units read `enabled`, held by their
   grant marker and `Requires=azazel-activated.service`. `azazel-nexus setup` prints the controller, the core governed units, entryd
   and Knowledge Lite in its `activation-units` step as a
   `systemctl status ... --no-pager` command (not the preflight); it
   reads only unit files and `/dev/null` masks (in `/etc`, and in `/run`
   marked `(runtime)`) and never asks the service manager.

   **Re-running `install.sh` on a running node.** A grantable unit that this
   boot's activation pass granted (no runtime mask, and its grant marker
   under `/run/azazel-activation/granted/` with `last-pass` naming this
   boot id) is enabled and left unmasked; the installer names it. Every
   other grantable unit ends masked for this boot as on a first install,
   including one newly added to the policy. The installer grants nothing:
   it writes no marker and starts, stops or restarts no unit. A kept unit
   whose unit file changed with the install is named too; a running one
   keeps its old definition until it is restarted, and the next boot's pass
   decides on the new one. (Before this, a re-run masked every grantable
   unit, running or not, and a later restart of a granted unit failed until
   the next boot.)

2. **First boot: the controller's decision.** On the normal path the
   controller makes one pass and exits. The same `ExecStart` branches to the
   bootstrap supervisor when a protected bootstrap selection exists (see
   [Debian installation](debian-live-install.md)), and a dependent unit's start
   can request another pass in the same boot. The expectations below are for
   a completed normal pass.

   ```sh
   systemctl show azazel-activated.service -p Result -p ExecMainStatus
   journalctl -b -u azazel-activated.service -o cat
   sudo tail -n 1 /var/lib/azazel/state/activation.jsonl
   ```

   A recorded refusal reads `Result=success`, `ExecMainStatus=0` and
   `az-activated completed safely: granted=0, withheld=N, reasons=...`
   (for example `no_generation` on a node with no promoted generation;
   `N` counts the governed units; `tail -n 1` of the ledger is only the newest
   record, so match it to this boot's journal before relying on it). Exit status 0 means the decision was
   recorded, **not** that a service was admitted. `systemctl status` then shows
   `inactive (dead)`, which is the normal end of a one-pass `Type=notify`
   service. A failed pass exits non-zero, usually with `az-activated failed
   before completing a safe pass: <label>`; a refusal of the service context
   or an unavailable pass lock prints a different message, and a pass that
   could not take the lock changes nothing. After any non-zero exit, check
   separately that the governed units are still masked and not running
   (`systemctl is-enabled`, `systemctl is-active`). Do not unmask anything by
   hand to recover: see [activation rehearsal](hil-runbooks/activation-rehearsal.md)
   for the refusal causes and the signed-approval path.

3. **What "not granted" and "masked" mean.** A governed unit that shows
   `Loaded: masked` and `Active: inactive (dead)` was not granted; this is
   the expected state until a signed approval is installed and a later boot
   admits the unit, and it is not a failure. A masked unit refuses
   `systemctl start`. The `services` section of `status --json` is a snapshot written by
   `az-units-observe`: a unit that systemd holds no object for shows
   `load_state: not-loaded` even when it is masked on disk, so `masked` is
   not guaranteed there. On a fresh snapshot the section is `degraded` /
   `unit_failed` when an observed unit is `failed` (this wins), otherwise
   `degraded` / `granted_not_started` when a unit this boot's pass granted
   reads `inactive` (the one-shot probe excepted when its result is from
   this boot), otherwise `unknown` / `unit_state_unread` when a unit
   could not be read. An old
   snapshot is `stale` and keeps its last values; one that was never written
   is `unavailable`.

4. **Read-only views.** `azazel-nexus health` prints `systemd units: unknown`
   by design: it does not query the service manager. For live unit state, use
   `systemctl` or the `services` section, which `azazel-units-observe.timer`
   feeds (the NOC timer feeds the `noc` section). Enable both once:

   ```sh
   sudo systemctl enable --now azazel-units-observe.timer azazel-noc-observe.timer
   azazel-nexus status --json
   ```

   The timers are configured to fire every 30 s and 60 s; a successful write
   is not guaranteed each time. The `services` snapshot is stale after 120 s,
   so a stopped observer shows as stale. `azazel-nexus setup` lists `operator-observers` as `needed`
   until both timers are enabled.

Hardware only (not established): that the controller runs and records its
decision at a real Debian 13 boot, that the governed units stay masked across
reboots (HG-01, HG-02), and that an admitted unit starts on the target. The
rehearsals in [activation rehearsal](hil-runbooks/activation-rehearsal.md)
and [VM integration](hil-runbooks/vm-integration.md) show mechanics on a VM
only.

## 1. Resource envelopes

Status: the resource envelopes and field behavior below are a **target contract**.
The read-only setup guide in §0 is implemented.

A resource envelope states how much the host can carry. It never states what
the host is permitted to do to the network. The full rule and its worked
examples are in [capability model](capability-model.md); the summary an
operator needs in the field is below.

The resource profile is selected from **usable RAM in MiB after firmware
reservation** — the figure the host actually reports, not the nominal module
size. That figure is the selector's only input; the measured Core reserve is
applied separately, after selection. Interface count is deliberately absent from
this table — it belongs to the topology profile and is established by
[commissioning](commissioning.md).

| Usable RAM (MiB, after firmware reservation) | Resource profile | Capacity permitted | Typical companion hardware |
| --- | --- | --- | --- |
| `< 7168` | `diagnostic` | inventory and diagnostics only; no policy activation | — |
| `7168` – `15359` | `core` | evidence, rules, packet metadata, enforcement, UI, deterministic voice | 4 cores / 8 threads, 512 GB encrypted SSD |
| `15360` – `31743` | `lite` | `core` capacity plus Suricata, local cognition, and Knowledge Lite | 4 cores / 8 threads, 512 GB encrypted SSD |
| `>= 31744` | `standard` | `lite` capacity plus concurrent analysis, wider local models, and module links | 6+ cores / 12 threads, 1 TB encrypted SSD |

Each threshold is the nominal size it admits minus a **1024 MiB
firmware-reservation allowance** (8192 − 1024, 16384 − 1024, 32768 − 1024), so
a machine sold as 8, 16, or 32 GB reaches the row named after it. Firmware takes
its cut before Linux sees the memory — UEFI runtime services, ACPI tables,
kernel-reserved regions, and above all integrated-GPU stolen memory, commonly
512 MiB and adjustable in BIOS. A measured 16 GB host reported 16,095 MiB
usable, 289 MiB under 16384.

**In the field:** if a host selects a lower profile than its label suggests,
read `MemTotal` in `/proc/meminfo` and check the BIOS video-memory aperture. A
host reserving more than 1024 MiB — a 2 GiB aperture, for instance — will still
land one row low. Report it with the measurement; it is fixed by measuring real
hardware, not by widening the allowance.

A 64 GB host with 12+ cores and 2 TB of storage selects `standard` and is
measured as the 64 GB performance class. It is not a separate tier.

**A resource profile grants capacity, never capability.** A `standard` host
whose interfaces are uncommissioned, or whose management path is not independent
of the enforced path, remains observe-only.
The operator interface shows each capability separately as well as the overall
`CORE`, `LITE`, or `FULL` summary, so a capable-looking machine is never
mistaken for a permitted one.

The system continuously observes CPU, memory, disk, thermal, battery, and
interface capacity. It uses those signals to shed optional work within the
envelope; it never uses them to weaken policy or to grant a capability that
topology, assets, or trust do not support.

## 2. Graceful degradation states

Each state is explicit in the operator interface and audit ledger. A degradation can reduce analysis quality or retention, but it must never silently broaden enforcement.

| State | Trigger | Remains available | Restricted or disabled | Operator signal |
| --- | --- | --- | --- | --- |
| Nominal | Health checks pass | All enabled components | None | Green status |
| Constrained | Resource threshold crossed | Evidence, existing policy, core enforcement | lower-priority analysis; reduced local model context | Amber capacity notice |
| Offline | Remote route unavailable | Local cognition, Evidence, deterministic core, enforcement | Remote cognition | “Offline: local cognition active” |
| External module unavailable | AZ-04 health failure | Edge core, Knowledge Lite, and verified cached context | affected full-node action; stale external data is labeled | Amber extension status; embedded Lite remains ready |
| Embedded Lite impaired | Knowledge Lite health failure | Edge core and unaffected embedded/external capability | actions requiring the impaired Lite service; full-node capability remains separately evaluated | Red source-specific warning |
| Sensor impaired | Capture adapter or sensor failure | Other sources, prior evidence, policy checks | Actions requiring missing sensor corroboration | Red source-specific warning |
| Enforcement degraded | Adapter cannot verify control state | Evidence, evaluation, operator guidance | New automated enforcement through that adapter | Critical warning and safe hold |
| Integrity recovery | Boot, signature, clock, or ledger anomaly | Limited diagnostics and protected evidence access | Policy activation, remote egress, module changes | Critical service-required state |

Transitions are evented, signed into audit, and surfaced in the UI and voice policy where severity warrants it. Returning to a higher state requires health verification; it is not automatic merely because a process restarted.

Every state above is a **capability** state. Azazel-Edge's deterministic
arbiter holds the same and only decision and enforcement authority in each of
them, and the records published to the operator and the audit ledger are
Azazel-Fabric contracts, not Nexus-local inventions. See
[contract ownership](contract-ownership.md).

## 3. Failure modes and responses

| Failure mode | Detection | Safe response |
| --- | --- | --- |
| Cloud loss or remote timeout | egress health and request deadline | Continue local cognition; retain sanitized request metadata locally; do not queue sensitive raw data for later upload. |
| Local model unavailable | model supervisor health check | Use deterministic summaries and evidence viewer; keep enforcement unchanged. |
| Sanitizer failure | policy or validation error | Deny external request; log reason; retain local-only path. |
| Conflicting cognition | merger comparison | Display disagreement and evidence citations; do not change arbiter outcome. |
| Knowledge package invalid or stale | signature/version/freshness check | Reject invalid package; keep last verified package with freshness label. |
| Disk pressure | retention monitor | Stop lowest-priority capture first, preserve audit/decision records, and alert operator. |
| Power loss | UPS/battery telemetry | Commit journaled data, checkpoint service state, initiate controlled shutdown at threshold. |
| Clock anomaly | trusted-time comparison | Mark temporal confidence degraded; block actions whose policy depends on trustworthy time. |
| Privileged adapter fault | command/verification failure | Roll back only verified reversible operation; lock new intents for affected scope; require acknowledgement. |

### Refusal logs

Each socket daemon (auditd, commissiond, watchdog, Knowledge Lite and the
fetch daemon) writes the requests it refused to its own `refusals.jsonl`:
`/var/lib/azazel/state/<daemon>/refusals.jsonl`, and
`/var/lib/azazel/fetch/partial/refusals.jsonl` for fetch. These files are
diagnostic, not audit evidence: they are not hash-chained, nothing verifies
them, and the audit chain and the M.I.O. route ledger are separate files with
their own limits. They are bounded (#211), so a caller that can reach a socket
cannot fill `/var/lib` through them:

- **Aggregated per caller.** The first refusal of a (caller uid, reason) is
  written as a `runtime.request_refused` line. Further refusals of that key in
  the next 60 s are only counted; when the window ends, one
  `runtime.request_refused_summary` line carries `suppressed` (the count),
  `window_s`, `unrecorded`, and the last suppressed refusal's
  `last_request_fingerprint` (and `last_verb` when it named a declared verb),
  and a new window opens. A continuing flood therefore writes one line a
  minute per key; once it stops, the last count is written within about a
  minute (the serve loop checks between connections). At most 1024 keys are
  tracked; the oldest is summarized and dropped to make room. Inside a window
  only the count and the last fingerprint are kept, so distinct frames
  repeated within one minute are no longer told apart line by line.
- **Other events apart.** Events that are not refusals (Knowledge Lite's
  `knowledge.lookup` lines) go to `events.jsonl` in the same directory, with
  the same rotation. They are not aggregated, and a flood of them never
  rotates a refusal line away.
- **Rotated by size.** Before a line would take `refusals.jsonl` (or
  `events.jsonl`) past 4 MiB it is renamed to `.1`, the previous `.1` to
  `.2`, and the previous `.2` is deleted. A daemon's refusal logs take at most
  12 MiB, and its other events at most another 12 MiB (only Knowledge Lite
  writes any). The newest lines are in the live file; read `.2`, `.1` and
  then the live file for chronological order. Rotated files keep the original
  owner and mode.
- **Never fatal.** A refused request did nothing, so a refusal line that
  cannot be written (a full disk, a removed directory) is counted, not raised;
  the daemon keeps answering. `unrecorded` counts refusals, not lines: a lost
  summary adds every refusal it stood for. `watchdog.status` reports the watchdog's
  counters as `refusal_log`: `written`, `suppressed`, `unrecorded`,
  `rotations` since start. The other daemons have no status answer that
  carries them; a summary line's `unrecorded` shows earlier losses.

The counts are since the daemon started and are not persisted: a restart
begins new windows, so the first refusal of each key after a restart is
written again.

### Audit chain retention (#211)

**Policy (owner decision, 2026-10-21): the audit chain is never deleted; a
low-capacity condition is a warning only.** auditd does not remove, truncate
or rotate away any segment of `/var/lib/azazel/state/audit/`, and nothing else
on the node does either. When space runs short it warns, in `azazel-nexus
status` (the `audit:` line, #231) and in the journal; it does not delete to
make room. This was the default since #224 and is now the policy. Why:

- **Evidence is not lost.** The chain is the record of what the node did and
  was asked to do. A retention window would remove the oldest evidence
  silently, on a schedule nobody reviewed for the case at hand.
- **A writer cannot push evidence out.** With deletion by age or by size, a
  compromised writer that floods the chain (up to its rate and daily
  limits) would force the oldest records out, including the ones that
  record how it was compromised. Without deletion a flood can only fill the
  disk, which is loud (the warning) and bounded per day by the limits in
  [Audit chain limits](integration-loop.md#audit-chain-limits-211-s3).

**Reading the warning.** `audit: ok -- WARNING: capacity warning (<reasons>):
nothing is deleted; ...` is not a failure; the chain verified at auditd's
start; the advisory names this policy ("retention policy: never delete,
warn only"). The reasons:

| Reason | Means | What to do |
| --- | --- | --- |
| `chain_size` | the segments total at least 1 GiB | Nothing urgent. At the normal 10–16 MiB a day this appears after two to three months and then stays on. Check that the free space still covers the yearly growth below, and export a copy if one is due. |
| `filesystem_free` | the ledger's filesystem has under 1 GiB free | Act. Plan more storage or a reinstall (below) before the disk fills. |

The journal carries the same reading once a day while it lasts:
`azazel-auditd: audit chain capacity warning: chain_bytes=... segments=...
filesystem_free_bytes=...; nothing is deleted`. If the filesystem does fill,
appends fail closed: auditd refuses writers rather than claim a record it
did not write, and the intake and explainer latch `storage_failed`.
Knowledge Lite also stops: when its clock floor cannot be written,
`knowledge.status` reads `unavailable` / `state_untrusted` and no reference is
served, static reference included, until space returns
([Knowledge Lite consumer](knowledge-lite-consumer.md#wall-clock-floor)).

**`/var/lib` capacity estimate** (details in
[Audit chain limits](integration-loop.md#audit-chain-limits-211-s3)). The
records that have limits and retention total about 0.9 GiB. The audit chain
is the only record without retention: about 10–16 MiB a day in normal
operation (roughly 4–6 GiB a year), and at most about 250 MiB a day from a
misbehaving explainer under the daily cap. Size `/var/lib` for the years of
service you intend, at about 6 GiB a year plus the 0.9 GiB and headroom.

**Moving old records off the node: copy, never delete.** Removing a segment
from `/var/lib/azazel/state/audit/` breaks the node, so it must not be done,
including after a verified copy:

- auditd verifies the whole chain at every start from sequence 1 and the
  all-zero genesis hash (`SegmentedLedger.verify`,
  `runtime/src/azazel_nexus_runtime/auditd.py`). With the oldest segment gone,
  the first remaining record does not follow sequence 0 and the chain is
  reported broken; with a middle segment gone, the next one does not chain on.
  There is no anchor to start from instead: the checkpoints are unsigned and
  "anchor nothing".
- A broken chain leaves auditd unverified: it refuses every append and
  `audit.bootstrap.observe`, withholds systemd readiness, and status shows
  `audit: FAILED`. auditd is bootstrap-critical: the bootstrap waits for its
  readiness, so the next boot does not complete.
- The bootstrap pre-start check reads the ledger directory from genesis too,
  against the head its signed policy pins, and refuses any file that is not a
  `YYYY-MM-DD.jsonl` segment (`runtime/src/azazel_nexus_runtime/bootstrap_audit.py`).

So the capacity remedies are **more storage** (a larger disk or partition
mounted for `/var/lib`, with the ledger copied over intact to the same path,
owner and modes; a symlink in the path is refused, since the bootstrap check
opens each component with `O_NOFOLLOW`) or a **reinstall**: export
the whole chain as below, then reinstall; a new chain starts from genesis only
through the first-install path, which requires an empty ledger directory. The
exported chain remains verifiable on its own.

**Export procedure.** It uses only the installed venv and coreutils. Do it in
a maintenance window, not during a bootstrap or activation pass. While auditd
is stopped, nothing is appended: the explainer's forwarded records are dropped
and counted in `audit_forward_dropped` (the incident ledger keeps them), and
`azazel-commissiond.service` stops with auditd (`BindsTo=`).

1. Note what is running, then stop auditd:

   ```sh
   systemctl is-active azazel-auditd.service azazel-commissiond.service
   sudo systemctl stop azazel-auditd.service
   ```

2. Verify the chain in place and record its head (the same verifier as the
   [integration-loop rehearsal](hil-runbooks/integration-loop-rehearsal.md)):

   ```sh
   sudo /opt/azazel-nexus/venv/bin/python -I -c 'import sys; from pathlib import Path; from azazel_nexus_runtime.auditd import SegmentedLedger
   ledger = SegmentedLedger(Path(sys.argv[1])); ledger.verify(); seq, head = ledger.head()
   print(sys.argv[1], "verified;", len(ledger.segments()), "segments; head", seq, head)' /var/lib/azazel/state/audit
   ```

   It must print `verified` with a non-zero head. If it raises
   `AuditChainBroken` instead, the chain is evidence of a fault: still copy
   it (steps 3 and 4), but report the break before going further; auditd
   started on it would show `audit: FAILED` and refuse every writer.

3. Copy **every** segment, from the first, to the external medium (mounted
   here at `/mnt/export`). The verifier starts at genesis, so a copy that
   leaves out the oldest segments cannot be verified. Write nothing into the
   ledger directory itself. (The ledger directory is `0700 azaudit`, so the
   globs below are expanded inside `sudo sh -c`, not by your shell.)

   ```sh
   DEST=/mnt/export/azazel-audit-$(hostname)-$(date -u +%Y%m%dT%H%M%SZ)
   sudo install -d -m 0700 "$DEST"
   sudo sh -c 'cp --preserve=mode,timestamps /var/lib/azazel/state/audit/*.jsonl "$1"/' sh "$DEST"
   ```

4. Record the hashes and the head next to the copy, and keep a second copy of
   both off the medium (for example in the operator's notes):

   ```sh
   sudo sh -c 'cd "$1" && sha256sum -- *.jsonl > SHA256SUMS && cat SHA256SUMS' sh "$DEST"
   echo "<sequence> <head hash from step 2>" | sudo tee "$DEST/HEAD"
   ```

5. Verify the copy with the same command as step 2, giving `"$DEST"` instead
   of the ledger directory. Its segment count and head must equal step 2's.
   `SHA256SUMS` and `HEAD` are not `*.jsonl` and are not read as segments.

6. Start auditd again, and commissiond if step 1 showed it active, then check
   that status shows `audit: ok`:

   ```sh
   sudo systemctl start azazel-auditd.service
   sudo systemctl start azazel-commissiond.service   # only if it was active
   azazel-nexus status
   ```

**On the ordinary path (ADR-0008).** When the integrated loop runs, the
chain's writer is `azazel-auditd-loop.service`, not the bootstrap helper
named above. Stop that unit in step 1 instead (commissiond is not running).
It is not started again in the same boot -- a `systemctl start` re-runs the
activation pass, which fails closed while other granted units run -- so step
6 is a reboot. Until then Knowledge Lite imports and trust changes are
refused (`audit_unavailable`) and the explainer's records are dropped and
counted as above.

**Continuity between exports.** Segments are daily and appends never go to a
day before the latest segment, so every segment older than the newest is
closed and never changes. A later export therefore holds the earlier export's
closed segments byte for byte: their lines in the two `SHA256SUMS` files must
match, and in the later copy the record at the earlier `HEAD`'s sequence
carries the earlier `HEAD`'s hash:

```sh
sudo /opt/azazel-nexus/venv/bin/python -I -c 'import sys; from pathlib import Path; from azazel_nexus_runtime.auditd import SegmentedLedger
seq, head = open(sys.argv[2]).read().split(); ledger = SegmentedLedger(Path(sys.argv[1])); ledger.verify()
print("continuous" if any(e.sequence == int(seq) and e.event_hash == head for e in ledger) else "NOT continuous")' "$DEST" /mnt/export/<earlier export>/HEAD
```

A mismatch on a closed segment, or `NOT continuous`, means the node's chain
changed after the earlier export: keep both copies and treat it as an
incident.

Keep every export; none of them replaces the copy on the node.

## 4. Field deployment kit

A deployment kit is intentionally serviceable and equipment-neutral:

- rugged x86_64 Linux PC with power supply, spare battery or DC power option, encrypted removable recovery media, and hardware inventory record;
- two or more labeled network adapters, approved cables, compact managed switch where required, and a passive tap or approved capture method;
- touchscreen or external display, keyboard/pointing backup, headphones or speaker for alerts, and visual-only operating option;
- sealed spare storage or approved encrypted evidence media, adapters, and a cable/test kit;
- printed or offline runbook with interface map, policy profile, break-glass procedure, and evidence custody record;
- an isolated lab profile and a production mission profile. Never test a new enforcement policy first on the live boundary.

## 5. Field workflow

1. Inspect seals, inventory, power, clock health, storage encryption, and policy/knowledge signatures.
2. Run read-only inventory, then commission each interface: confirm its composite identity and its logical role (protected, observation, management, decoy, egress/module) explicitly. Roles are never inferred from an interface name, link state, or default route, and an unconfirmed interface stays unassigned and unusable. See [commissioning](commissioning.md).
3. Activate the verified generation; until it exists no operational service is running. Start in observe-only mode and validate visibility, evidence flow, and that the observation interface has transmitted nothing.
4. Load the approved mission profile; confirm the displayed enforcement scope and rollback conditions.
5. Enable bounded controls only after an operator acknowledgement where the policy requires it. A high-impact network change additionally requires an independent management path or physical console and a two-stage commit: acknowledge verified reachability within the lease window or the change rolls back automatically.
6. During operation, use the UI for evidence and decision review; treat M.I.O. as an investigator, not an actuator.
7. On exit, export or seal evidence according to the mission retention policy, revoke temporary credentials, and record hardware custody.
8. To hand an incident to an expert, write the offline handoff package with `sudo azazel-nexus handoff export --incident latest --output-dir DIR` and give the expert the directory and the printed manifest digest. Nothing is uploaded; identifiers are suppressed by default. See [handoff package](handoff-package.md).

## 6. Operator experience

The primary interface is a touch-friendly status-first console. It must make four questions answerable within one screen: What changed? What evidence supports it? What is currently enforced? What needs an operator decision?

At the node's own screen the console opens already logged in: install the desktop entry for the operator's desktop user as in [opening the console logged in](operator-ui.md#opening-the-console-logged-in-adr-0028-d7); when a session ends, one press of the desktop icon logs in again.

The UI groups information by mission state rather than by internal service. Every recommendation shows source, freshness, confidence, and cited evidence. An approval screen restates action scope, duration, policy rule, and rollback path before it can reach the Action Arbiter.

### Operator console operations (`az-opsd`, ADR-0028)

Status: **implemented, not verified.** Code and unit tests
(`tests/unit/test_opsd.py`, `tests/unit/test_opsd_netroles.py`,
`tests/unit/test_opsd_bandwidth.py`, `tests/unit/test_opsd_recommission.py`)
only. Nothing
has run on a systemd host with polkit, with `CAP_NET_ADMIN` as `azops`, or on
the target hardware; whether polkit, systemd, `ip`, `nft` and `tc` allow and refuse
exactly what is written here is a host's to show.

[ADR-0028](adr/0028-operator-console-operations.md) lets the operator console
perform a fixed set of operations. This build has the operations service,
service restart, the access point's joining details, network role
assignment, the bandwidth limits an operator sets, and re-commissioning
with its root helper ([ADR-0031](adr/0031-console-recommissioning-signing.md),
accepted 2026-12-12; [below](#console-re-commissioning-adr-0028-d6-b-adr-0031)).

- **Service.** `azazel-opsd.service` runs `az-opsd` as `azops`: not root, no
  supplementary group, `CAP_NET_ADMIN` only (bounding and ambient, for the
  network roles), `AF_UNIX AF_NETLINK` only, the host's network namespace
  (no `PrivateNetwork=`, which would hide the interfaces), `IPAddressDeny=any`,
  writing only `/var/lib/azazel/state/ops` and, optionally, the M.I.O. settings leaf `/var/lib/azazel/state/mio-settings` (pinned by
  `hardening._check_ops_unit`; no other unit may hold `CAP_NET_ADMIN`). It is not governed and not enabled by the
  installer; `systemctl enable --now azazel-opsd.socket` makes it available,
  and systemd starts it at boot (the socket wants it, for the bandwidth
  limits) and otherwise on the UI's first request. Only `az-ui` can reach the
  socket ([operator UI](operator-ui.md#operations-adr-0028)).
- **Verbs.** A fixed table: `service.restart`, `ap.details`, the read-only
  `records.recent`, `net.state`, `net.plan`, `net.apply`, `net.confirm`,
  `net.rollback`, `recommission.state`, `.start`, `.next`, `.payload`,
  `.cancel`, `bw.state`, `bw.set`, and `mio.settings.state`,
  `mio.settings.set`. Each validates its arguments; there is no shell and no
  free-form command or path.
- **Service restart.** One unit from `ops_contract.RESTARTABLE_UNITS`: the
  intake, the explainer, Knowledge Lite, the M.I.O. entry and reference
  services, and the two operator observers. `az-opsd` calls `RestartUnit`
  over the system bus through a session whose only call shape is that one;
  the polkit rule `/usr/share/polkit-1/rules.d/50-azazel-opsd.rules`
  (installed by `install.sh`) allows `azops` exactly those restarts and
  refuses it every other unit action. polkitd must be installed and running,
  or systemd refuses every restart and the console says so. A governed unit
  whose grant marker for this boot is absent is refused (`not_granted`)
  before the bus; a masked unit is refused by systemd. The activation
  controller still stops nothing.
- **A later start in the same boot.** Every governed unit has `Requires=`
  on `azazel-activated.service`, and the controller exits after its pass.
  So `systemctl start` of a governed unit, a `service.restart` here, or a
  unit's own `Restart=` starts the controller again. While this boot's
  recorded grant is in use (its markers, its pass summary and its ledger
  record agree, and at least one of its units is running), that start
  records `activation.earlier_pass_in_force`, sends READY and changes
  nothing; the unit still starts only under its marker. Otherwise it runs
  a full pass as before. A new decision needs a reboot. Before this
  change, such a start ran a second full pass that met the running units,
  ended in `RollbackFailed` and left every governed unit masked
  ([design §10, M-5](activation-observe-baseline.md)); this was seen on the
  pilot machine on 2026-12-12. *Implemented*, not yet run on the target
  hardware.
- **Access point details.** `az-opsd` reads `/etc/hostapd/azazel-gateway.conf`
  (root-owned regular file, no symbolic link) through group `azops`:
  `install.sh` sets an existing root-owned file to `root:azops 0640`. A file
  written afterwards by another tool keeps that tool's mode, and the console
  then says it cannot read it; re-run `install.sh` or set the group by hand.
  Only an inline `wpa_passphrase` is shown; a `wpa_psk_file` is not followed.
- **Network roles** (D6 a, `ops_netroles`). The operator gives each physical
  device a role: external (the uplink), internal (the protected LAN behind
  `br0`) or unused. `net.plan` checks the roles against the node as it is now
  and says what would change; it changes nothing and is not recorded. Errors
  block apply: not exactly one external device, a device without a role or
  not found, an external device with no IPv4 address, a wireless internal
  device other than the access point's radio (`interface=` in the hostapd
  file), the access point's radio not internal, or `br0` missing or without
  an address. `net.apply` (fresh login) recomputes the plan and refuses if
  it differs from the one the operator saw (`net_plan_changed`). It saves
  what it will undo to `/var/lib/azazel/state/ops/net-pending.json` (0600)
  before it changes anything, then runs, with fixed argument vectors, `ip link
  set dev <device> nomaster` / `master br0` / `up` for the wired internal
  devices and `nft -f -` with Nexus's own two tables, `inet azazel_nexus_roles`
  and `ip azazel_nexus_roles_nat`, rendered from a fixed template (input: drop
  except loopback, replies on the uplink, and SSH, DNS, DHCP and ping to
  `br0`'s address from the protected LAN; forward: protected LAN to the
  uplink and its replies; masquerade on the uplink). Unlike the field
  console prototype it accepts nothing on the uplink but replies (no SSH or
  HTTP from the uplink, no decoy relay ports). Edge's tables -- `inet
  azazel_edge` and the tables its Debian gateway procedure installs, `inet
  azazel_gateway` and `ip azazel_gateway_nat` -- and the retired `inet
  azazel_decoy` are never named in a command, read or changed (owner
  decision 2026-12-12). **Limit:** in nftables every base chain at a hook
  sees each packet and a drop in any of them is final, so Nexus's tables can
  only narrow what Edge's gateway tables allow. While Edge's gateway filter
  table is loaded and forwards only to the uplink it was set up for,
  choosing another uplink here does not make traffic flow through it; the
  plan warns whenever that table is present (`edge_gateway_rules`). A failed step is undone at
  once. Unless `net.confirm` (fresh login) comes within 180 s, `az-opsd`
  undoes the apply by itself: the bridge ports it added or removed, and the
  two tables as they were (or deleted, if they did not exist). `net.rollback`
  undoes it at once and never needs a fresh login. The revert survives a
  restart of `az-opsd`: it reads the saved file at start and reverts when
  the deadline (boot-wide monotonic clock) has passed. If `az-opsd` is
  stopped by hand it reverts at its next start, which the console's next
  request causes. After a reboot the kernel state is the boot's own again;
  `az-opsd` then runs nothing and records `net_reverted_by_reboot`. A saved
  file it cannot read blocks further applies and is reported; an
  administrator reviews and removes it by hand.
- **What network roles do not do** (left out by owner decision 2026-12-12;
  persistence is for a later ADR). It changes only the running kernel
  state, and the operator is told so: the plan says, and the confirm answer
  repeats, that the assignment returns to the previous one when the machine
  restarts. It writes nothing under `/etc` (systemd-networkd, NetworkManager,
  hostapd and nftables files), does not drive NetworkManager, restarts no
  gateway, access point or DNS unit and obtains no address for an uplink; so
  a confirmed assignment lasts until the next boot, a new uplink must already
  have an address, and the access point stays on the radio hostapd is
  configured for. Those need root or more than `CAP_NET_ADMIN` and wait for
  an owner decision (ADR-0028 D3). Changing roles also leaves the signed
  commissioning behind: the gateway observation may stop until the node is
  commissioned again, and the plan says so.
- **Re-commissioning** (D6 b, `ops_recommission`): see
  [Console re-commissioning](#console-re-commissioning-adr-0028-d6-b-adr-0031).
- **M.I.O. settings** (D6 c, `ops_mio`, unblocked by ADR-0030).
  `mio.settings.set` (the session only; owner decision 2026-12-12) writes
  `/var/lib/azazel/state/mio-settings/settings.json` (`azops`, 0640, in a
  setgid `azops:azmioadvice 2750` directory the installer creates; `az-opsd`
  has it as an optional write path): route `local` with one or two models the
  root-owned pin file names, in the order to try them, or route `none`. It
  carries no digest. The external route, a model the pins do not name, and
  `local` without a loadable pin file are refused before anything is
  written; the result record keeps the setting before and after. `az-opsd`
  stays `azops` and cannot write the pin file. `mio.settings.state` (read-only,
  not recorded) also reports whether this boot granted
  `azazel-mio-advised.service` (its grant marker). See
  [M.I.O. advice](mio-advice.md#the-operators-settings-adr-0028-d6-c).
- **Nexus decides nothing.** The roles are exactly what the operator chose;
  nothing is proposed from an alert or another record, and the ruleset is a
  fixed template (CONTRIBUTING.md).
- **Ledger** (D5). `/var/lib/azazel/state/ops/ops.jsonl` (`azops`, 0600), one
  hash chain (`azazel_nexus.audit.AuditLedger`). Before acting: `ops.request`
  with `request_id`, `verb`, validated `arguments`, `session` (a keyed
  fingerprint, never the session id or the CSRF token) and `login_age_s`.
  After: `ops.result` with `result` and `exit_status` (`ok`, `refused`,
  `failed`) and, for the network verbs, `detail`: the plan's digest, the
  steps, the applied ruleset's SHA-256, the previous tables' SHA-256, the
  bridge ports added and removed and the deadline (apply); whether the undo
  succeeded and why it ran (rollback). The automatic revert is recorded the
  same way with no session (`session` and `login_age_s` null, `arguments`
  `{"reason": "timeout"}` or `{"reason": "reboot"}`); it reverts even when
  that record cannot be written, since leaving an unconfirmed change in place
  is the worse failure (the one exception to D5's refusal on a failed
  append; owner decision 2026-12-12). A failed first append refuses the operation. The passphrase is
  never written; only that the details were shown. A request with no result
  record means the service stopped in between. `az-opsd` verifies the chain at
  start and does not start on a broken one. The file has no rotation yet.

### Bandwidth limits (ADR-0028 D6 d)

Status: **implemented, not verified.** Unit tests with a fake `tc` only
(`tests/unit/test_opsd_bandwidth.py`); no traffic has been shaped on a host,
and whether these `tc` lines load, and hold traffic to the ceilings, under
`CAP_NET_ADMIN` as `azops` is a host's to show.

- **What it is** (D8). An operator names devices on the protected LAN and
  gives each a user role (管理者, 運用者, 利用者, ゲスト, 制限付き); each role has
  a download and an upload ceiling (kbit/s, 0 = none). Nexus applies exactly
  that. It never sets or changes a limit by itself, never from an alert or
  another record, and never stands in for Edge when Edge is degraded or
  absent. Edge remains the only authority that restricts a source because
  of what it did. A ceiling applies to each device of the role (the field
  console prototype shared one download class per role). A device nobody
  registered gets the default role: 利用者 (`user`) on a new node (owner
  decision 2026-12-12), or another role or none if the operator chooses.
  Until an operator saves something in the console, `az-opsd` applies
  nothing; from then on the saved limits apply at every boot.
- **Where it applies: `br0` only.** Download is an htb root `a28:` on
  `br0`'s egress: one class per limited device, chosen by a `u32` match on
  the address its DHCP lease gives now, a default class for the rest, and an
  unlimited class that the node's own traffic to the LAN (the console, DNS,
  DHCP) is sent to first. Upload is an `ingress` qdisc on `br0`: traffic to
  the node's own address passes first, then one `u32` filter per limited
  device polices its source address at the role's upload ceiling (drop over
  the rate, burst 100 ms of the rate, at least 16 kB), and a last filter
  polices everything else at the default role's ceiling when there is one.
  IPv4 only: IPv6 traffic to the LAN goes to the default class, and IPv6
  uploads are not policed. One `tc -batch -` per change, fixed lines built
  from validated addresses and numbers; no shell, no nftables, no mark.
- **Beside the decoy (ADR-0029).** The decoy's shaper owns the upstream's
  egress root qdisc and refuses to start on a root it did not make. The
  bandwidth limits never name the upstream: upload is policed where it
  enters the node, on `br0`, before NAT, where the source is still the
  device's address, so no class under the decoy's htb and no nftables mark
  is needed and neither component can take over or delete the other's
  qdisc. (The field console prototype marked packets with nftables and added
  classes under the upstream's htb; on the pilot that had to be switched off
  once the decoy owned the root.) On `br0` the same rule applies the other
  way: a root qdisc that is neither a kernel default nor `a28:`, or an
  ingress or clsact qdisc `az-opsd` did not add during this boot, is left
  alone, and the console says the limits are not on (`qdisc_foreign`, or
  `ingress_foreign`, where download is still applied). Retire the field
  console prototype's own shaping on the pilot before using these limits,
  or its `htb 1:` root on `br0` is refused this way.
- **Device identity.** A device is recognised by the hardware address in
  dnsmasq's lease file (`/var/lib/misc/dnsmasq.leases`, read-only), but no
  hardware address leaves the function that reads it: the device's id is
  HMAC-SHA256 over the address with a random key in
  `/var/lib/azazel/state/ops/bandwidth.key` (0600), cut to 16 hex digits.
  The settings (`bandwidth.json`, 0600: roles' ceilings, the default role,
  each registered id with its name and role, whether paused), the ledger,
  the console and the journal see only that id, the lease's address and the
  host name the device announced. Whether the gateway's dnsmasq writes that
  lease file on the pilot is to be checked (not verified).
- **Following the leases.** Every 30 s between requests, and at once after
  a change, `az-opsd` renders what the settings and the current leases ask
  for; when that differs from what it applied this boot
  (`bandwidth-applied.json`) or its qdiscs are gone, it removes its own
  qdiscs and applies them again, and records an unattended `bw.set` with
  `{"reason": "reconcile"}` (`bw_reapplied`). A check that finds everything
  in place writes nothing; a lasting failure is recorded once.
- **At boot.** `azazel-opsd.socket` has `Wants=azazel-opsd.service` (owner
  decision 2026-12-12), so once an operator has enabled the socket,
  `az-opsd` starts at boot and puts the saved limits on `br0` without a
  console request. It is the same unprivileged service; no unit, account or
  capability is added, and it does not depend on the activation pass. If
  `br0`, its address or the lease file is not there yet, it retries every
  30 s and records nothing for the first 300 s after boot.
- **When they are not in force.** While `az-opsd` is not running (the
  socket not enabled, or the service stopped by hand). While paused (**上限をすべて止める**):
  `az-opsd` removes its own qdiscs and keeps the settings. To remove them by
  hand: `sudo tc qdisc del dev br0 root` only if `tc qdisc show dev br0`
  shows `htb a28:`, and `sudo tc qdisc del dev br0 ingress` only if the
  ingress qdisc is `az-opsd`'s.
- **Undo.** Every change is undone by choosing the earlier value and
  pressing again, or by pausing. There is no automatic rollback: the node's
  own traffic to the LAN is never limited, so a limit cannot cut the
  operator off from the console.
- **Ledger.** `bw.set` records its validated arguments (an opaque id, the
  operator's name for the device and its role, ceilings, or `enabled`), and
  in the result the status, a reason, the rendered digest and the number of
  devices limited each way; never an address.

### Console re-commissioning (ADR-0028 D6 b, ADR-0031)

Status: **implemented, not verified.** Code and unit tests
(`tests/unit/test_opsd_recommission.py`, `tests/unit/test_recommission_helper.py`,
which runs a full and a renewal run end to end with the product's
commissioning, activation and trust calls faked). Nothing has run on a
systemd host with polkit, on the target hardware, or with a real signature;
whether polkit, systemd and login1 allow and refuse exactly what is written
here is a host's to show.

- **The run.** `recommission.state`, `.start`, `.next`, `.payload` and
  `.cancel` keep a run's stages in `/var/lib/azazel/state/ops/recommission.json`
  (0600): `full` (draft, proposal, activation, install, two reboots,
  Knowledge Lite, verify) or `renew` (activation, install, two reboots,
  verify). `needed` means network roles were confirmed in the console after
  the last re-commissioning `az-opsd` recorded as done; `az-opsd` cannot read
  the signed record (encrypted, root) and does not compare against it. A
  `full` run commissions exactly the roles confirmed there: external as
  `wan`, internal as `protected_ap` for a radio and `protected_wired`
  otherwise, unused as `skip`.
- **The root helper** (ADR-0031 D2). `azazel-recommission@<step>.service`,
  the second and last root unit, runs `/usr/libexec/azazel/az-recommission-step
  <step>` with `<step>` one of `draft`, `proposal`, `activation`, `install`,
  `knowledge`, `abandon`; the program refuses any other argv. `az-opsd`
  writes the request to `/var/lib/azazel/state/ops/recommission-request.json`
  (`azops`, 0600; roles, a SHA-256 and a signature as hex, nothing else)
  and calls `StartUnit` of that one instance through a session that can send
  nothing else. The polkit rule
  `/usr/share/polkit-1/rules.d/49-azazel-recommission.rules` allows `azops`
  to start exactly those six instances (and to reboot, below);
  `50-azazel-opsd.rules` still refuses it every other unit action. The
  helper writes its result and the payload copy for download into
  `/run/azazel-recommission` (tmpfs, `root:azops 2750`), and `az-opsd`
  reads the answer from its loop (`tick`) because a step can take longer
  than one console request waits (up to 15 minutes; the card says the
  stage is working). An answer whose token is not the request's is ignored.
  The helper runs the product's own code in process: the commissioning
  wizard with the console's roles (`az-nexus-commission commission
  --gateway --operator LABEL --console-roles`, which reads
  `/etc/azazel/commissioning/console-roles.json`, root 0600), `commission-review`,
  `proposal-export` (the M.I.O. ceiling of the previous proposal, `CORE`
  without one), `proposal-review --check-current-hardware`, `az-activation
  generation-publish`, `request` (`approval_id console-RUN`, the next
  sequence above the high-water floor, the policy's lease cap) and `install
  --replace`, and `trust-enroll`. The console's press and confirmation stand
  for the typed words; every verifier is the terminal procedure's. The
  operator label is the one enrolled, unrevoked operator (today `owner`);
  with none or more than one the helper refuses.
- **What it moves, never deletes.** `draft` moves the previous draft,
  proposal, their signatures, `lite-enrollment.json` and the reviewed
  signature under `/etc/azazel/mio-profile/` into
  `/etc/azazel/commissioning/archive-RUN/previous/`. A cancel before install
  (`abandon`) moves what the run made into `archive-RUN/abandoned-N/` and
  puts `previous/` back. A cancel after the activation stage leaves the
  generation it published; the installed approval is unchanged. `knowledge`
  moves the old Knowledge Lite trust root's contents into
  `/var/lib/azazel/lite-trust.previous-RUN/` and enrolls the previous
  request under the new commissioning digest. An administrator removes the
  archives by hand when they are no longer needed.
- **Signatures** (ADR-0031 D1). No signing key is on the node. Each signature
  stage keeps only the payload's purpose, SHA-256 and size; the operator
  downloads the payload (D6: never displayed), signs it on the workstation
  with `tools/operator_sign.py`, which prints the signature as
  `signature_hex`, and pastes that back. `az-opsd` accepts it only with the
  SHA-256 it showed; the helper places it only for a payload with that
  SHA-256, and the product's verifiers decide. A refused signature changes
  nothing and the stage is offered again.
- **Reboots** (ADR-0031 D3). A reboot stage starts only after this boot's
  activation pass wrote `/run/azazel-activation/last-pass`; it records the
  boot id and the press, and the next `tick` asks login1 for `Reboot` (polkit:
  `org.freedesktop.login1.reboot` and `reboot-multiple-sessions` for `azops`,
  not `reboot-ignore-inhibit`). If login1 refuses (an inhibitor, polkit, no
  bus), the card says to restart the machine by hand. After the boot,
  `az-opsd` (started by the console's next request) sees the new boot's
  pass summary, finishes the stage and records that with no session. It
  never starts the activation controller and relies on one pass per boot.
- **Re-entry** (ADR-0031 D4, [commissioning §10](commissioning.md#10-closing-and-re-entering-commissioning)).
  Local console (loopback), the login code, a login made in the last 15
  minutes and the run state are the re-entry condition for console
  re-commissioning. A run can be called off until the activation approval is
  replaced.
- **Ledger.** The stage, the payload SHA-256, the SHA-256 of the pasted
  signature (not the signature), the helper's answer, the reboot request and
  its answer; `verify` records the granted count and the withheld units with
  their reasons from the pass summary.

#### The prototype's seed (ADR-0031 D7)

The field console prototype (`proto/field-console-netroles`) signs with the
owner's seed kept on the node (`/etc/azazel/field-console/owner.seed`). Once
a console re-commissioning has completed on the pilot with this build, the
seed is removed from the pilot by hand, and the prototype's unit with it:

```sh
sudo systemctl disable --now azazel-field-recommission.service 2>/dev/null || true
sudo shred -u /etc/azazel/field-console/owner.seed
sudo test ! -e /etc/azazel/field-console/owner.seed && echo removed
```

The owner's key stays on the workstation. If the seed was ever copied
elsewhere, treat the owner key as exposed and rotate it (enroll a new
operator key, revoke `owner`).

### Edge-directed decoy (ADR-0029)

Status: **implemented, not verified.** Off by default and not part of first
light. Four governed units (`azazel-decoy-shape`, `azazel-decoy`,
`azazel-wan-suricata`, `azazel-decoy-evidence`) start only when the
activation policy and the signed approval name them, on a node with a signed
gateway path and a launchable Edge. Edge alone redirects; Nexus ships Edge's
redirect policy as a file (`/etc/azazel/decoy/edge-redirect-policy.yaml`)
and never asks Edge for anything. The decoy's records are under
`/var/lib/azazel/decoy-records` and are removed after 30 days; its SSH
host key is generated on first start under `/var/lib/azazel/decoy-state`.
Parts,
privileges and what is left for later PRs: [deception](deception.md).

To see what a running decoy holds on the host:

```
sudo nft list table inet azazel_decoy
tc qdisc show dev <wan-interface>
cat /run/azazel-decoy-evidence/decoy-separation.json
sudo ls /var/lib/azazel/decoy-records
```

Stopping `azazel-decoy-shape.service` removes the table and the WAN qdisc
and stops the units that require it; the evidence file goes with its unit,
so Edge refuses to redirect.

## Activating the integrated loop (observe baseline, #206)

The boot-time `az-activated` pass can grant the five SUPPORTING loop units
(`azazel-edge-intaked`, `azazel-incident-explaind`, `azazel-edge-probed`,
`azazel-mio-entryd`, `azazel-knowledge-lited`), the loop's audit writer
`azazel-auditd-loop` (2026-10-30, [ADR-0008](adr/0008-lite-trust-operations.md);
needed for any Knowledge Lite import or trust change, see below) and, when the
policy, generation and approval name it, the model-free playbook reference
service `azazel-mio-referenced` (proposed 2026-10-28,
[§6](activation-observe-baseline.md#6-owner-decisions); without it a deterministic
handoff reports `reference_service_unavailable` and shows the fixed notice only)
when every input of
[§8 of the design](activation-observe-baseline.md#8-p4-supporting-wired-into-the-pass)
verifies: full commissioning evidence, the declared node and epoch from the
deployment declaration, `/etc/azazel/activation/policy.json`, the high-water
floors and clock, an observe-baseline generation matching the installed unit
files, a signed v2 approval naming the units, and node health. Since P5 the
same pass can also grant `azazel-edge-core.service` when the policy, the
generation and the approval name it
([§8.1](activation-observe-baseline.md#81-p5-edge-core-in-the-pass)):
`generation-publish` then pins the installed Edge package digest and the
digests of the extracted `bin/azazel-edge-core` and
`config/redirect_policy.yaml` (which must equal the manifest's component
digests and the archive's members, and be root-owned, not group or other
writable, and not links), and the pass grants edge-core only when the
package checks pass, the installed package and extracted files are the
pinned ones, and `azazel-edge-probe-preflight.service` wrote a
healthy result in this boot (`running` is not required). Otherwise edge-core
is withheld (`edge_not_ready`) and the SUPPORTING units are still granted;
an installed package other than the signed one, or an extracted binary or
policy rewritten after publication, refuses the whole pass, and needs a new
publish, request and signature. Health is trust in the `azprobe` account:
it can report the signed package healthy, never make another one
launchable.

- A grant **enables** a unit for the next boot and writes
  `/run/azazel-activation/granted/<unit>`; it never starts anything. Each
  governed loop unit has `ConditionPathExists=` on its marker, so at boot a
  unit enabled by an earlier pass starts only if this boot's pass granted it
  again; otherwise systemd skips it (`unmet condition check`). Markers vanish
  at reboot and are recreated by every pass.
- **Granted, not started.** `az-units-observe` also records which grant
  markers it found (`units-status/v2` and later, `granted`). A unit that is granted
  this boot and reads `inactive` is listed by `azazel-nexus status` under the
  unit-states line as `granted, not started`, and the `services` section is
  `degraded` / `granted_not_started`
  ([ADR-0025](adr/0025-granted-units-start-after-withholding-boot.md)). The
  boot queued no start job for it (it was not enabled, or a persistent mask
  from an older build is still on it), or it was started and then stopped.
  Check `systemctl is-enabled <unit>` and `ls -l /etc/systemd/system/<unit>`;
  a granted unit starts at the next boot once it is enabled and carries no
  persistent mask. Nexus starts nothing. Just after the pass, while the
  boot's start job is still queued, one snapshot can show this; the next one
  (30 s later) shows the unit running. `azazel-edge-probed.service` runs
  once and exits, so it reads `inactive` after a good run too; it is not
  listed when its result (`az-edge-probed`, probe contract v2) names this
  boot, and is listed when there is no result from this boot.
- **Why this boot's pass withheld.** After a pass has appended its
  `activation.inputs_incomplete` record to the activation ledger, it writes
  a copy of its decision to `/run/azazel-activation/last-pass` (root-owned
  `0644`, fixed labels only;
  [ADR-0027](adr/0027-status-shows-activation-decision.md)).
  `az-units-observe` carries it into `units-status/v3`, and status shows it
  under the unit-states line: when the pass ran, the ledger record's
  sequence number, how many units it granted and withheld, each withheld
  unit grouped by its reason label (for example `health_not_established`),
  the health checks that were not `ok` (for example
  `commissioning_mount_timeout`) and the producers that were missing. The
  UI's unit map shows the same line. The ledger is the record and the
  summary a copy for reading: a pass that fails to write it changes no
  grant. When there is no summary, status says why: no pass completed in
  this boot or a narrowing removed it, the file was refused, it is from
  another boot, or this boot's id could not be read. To check the copy
  against the record, find the row with that sequence number in
  `/var/lib/azazel/state/activation.jsonl` (root only).
- **Commissioning mount timeout.** The pass is unhealthy
  (`commissioning_mount_timeout`) and grants nothing while the
  `x-systemd.device-timeout=` of the `/etc/azazel/commissioning` fstab line is
  below the measured TPM unlock time times two (300 s before three boots are
  measured), and `install.sh` refuses for the same reason. A too-short
  timeout fails the mount before the TPM unlocks and the pass withholds
  everything anyway; the check names the cause instead. See
  `sudo python3 -IS tools/commissioning_mount_timeout.py check /` and
  [commissioning storage at boot](commissioning-storage-at-boot.md#device-timeout-and-the-measured-unlock)
  for the measurement.
- Read the result with `journalctl -b -u azazel-activated.service -o cat`
  (`granted=N`) and the last `activation.inputs_incomplete` entry of
  `/var/lib/azazel/state/activation.jsonl`: `missing_producers` lists only the
  inputs that failed (plus the two not required for this scope, and
  `edge_evidence` unless edge-core was launchable), and
  `observed_inputs.producers` shows `verified`, `failed` or `not_attempted`
  for each. `observed_inputs.edge_evidence` and `edge_package_binding` say
  why edge-core was or was not launchable, and the `activation.unit_withheld`
  entry for it names the failed checks. `observed_inputs.commissioning_storage`
  (`luks_backed` or `not_luks_backed`; absent when it cannot be determined:
  the path or `/sys/dev/block` unreadable, or an anonymous device) says
  whether `/etc/azazel/commissioning` was on LUKS during the pass: a volume left
  locked reads `not_luks_backed`. It is diagnostic only and decides nothing.
  The entry contains no identity, digest, device or path.
- **Requiring a synchronized clock (optional, #251 M-1).** By default the
  pass trusts the OS clock down to the high-water floor, so a node without an
  RTC, or one whose clock is not synchronized yet, can accept an approval
  that has already expired in real time
  ([design §10.2](activation-observe-baseline.md#102-residual-risks)). To
  refuse that instead, put `"require_clock_synchronized":true` in
  `policy.json` (canonical form: sorted keys, so between `"operators"` and
  `"resource_floors"`). The pass's `trusted_clock` then also requires
  systemd-timesyncd's marker `/run/systemd/timesync/synchronized` (a
  synchronization happened in this boot); without it `trusted_clock` is
  `failed`, `observed_inputs.clock_synchronization` is `not_proven`, and
  nothing is granted. The pass reads the marker once and never waits itself.
  **Enable `systemd-time-wait-sync.service` on such a node**
  (`sudo systemctl enable systemd-time-wait-sync.service`): the controller is
  `After=time-sync.target`, so the service holds it until timesyncd has
  synchronized. Without it the pass races the first synchronization (on the
  VM about 33 s after boot, while the controller runs about 10 s after boot
  when no LUKS passphrase holds it back) and is likely to refuse that boot
  with `not_proven`. With it enabled, a node that cannot synchronize
  (offline) makes the controller wait **indefinitely**: its start timeout
  does not count an ordering wait. Nothing is granted while it waits
  (fail-closed), but the loop does not come up until the clock synchronizes.
  Without it, an offline node refuses every boot. Only timesyncd writes the
  marker, so a node that keeps time with chrony or another daemon refuses
  every boot either way. Absent or `false` keeps the default, and needs no
  wait-sync service. The field is part of
  the policy: changing it changes `policy_digest`, so the installed approval
  no longer verifies and a new request, signature and install are needed, as
  for any policy change. A package from before this field refuses a policy
  that carries it.
- To withdraw: remove `approval.json`/`approval.sig`, raise the declared
  `security_epoch`, revoke the operator, or let the approval expire. The next
  boot's pass then grants nothing, writes no marker, and the units stay
  masked and unstarted.
- The inputs come from `az-activation generation-publish`, `request` and
  `install` (below) and the off-host signer. The reboot sequence is not yet
  confirmed on a VM (P6; procedure in the
  [activation rehearsal](hil-runbooks/activation-rehearsal.md)). Until then the
  [integrated loop rehearsal](hil-runbooks/integration-loop-rehearsal.md)
  still uses its rehearsal-only start.

### Knowledge Lite trust operations while the loop runs (ADR-0008)

Every Knowledge Lite change is recorded in az-auditd **before** it happens,
and is refused when it cannot be. On the ordinary path the writer is
`azazel-auditd-loop.service` ([ADR-0008](adr/0008-lite-trust-operations.md)),
a loop unit like the others: to use any of the commands below, name it,
with `azazel-knowledge-lited.service`, in `policy.json`, publish the
generation, request and install the signed approval; the next boot's pass
grants both. The bootstrap helper `azazel-auditd.service` and
`azazel-commissiond.service` stay outside the loop. Each command runs as root
on a local terminal; the inputs are fixed leaves that root installs
`root:azcommission 0640` in `/etc/azazel/commissioning/`; no command takes a
path, key or flag.

| task | input leaf | command (`sudo /opt/azazel-nexus/venv/bin/python -I -m azazel_nexus_runtime.commission_cli ...`) |
| --- | --- | --- |
| first registration of the trust root | `lite-enrollment.json` | `trust-enroll` |
| import a bundle | the store inbox (`knowledge/inbox/`) | `knowledge-import --entry <sha256 hex>` |
| rotate or replace keys, with their anchor | `repin-anchor.json` | `trust-repin --reason {rotation,recovery,compromise}` |
| accept a signed revocation list | `lite-revocations.signed` | `knowledge-revocation-accept` |

- **Enrollment** binds the keys, roles, threshold (an integer from 1 to the
  keys that can meet it), epoch, export policies and the revocation authority
  to this node's verified commissioning, shows them, and asks for fresh
  confirmation words. The request format and every refusal are in
  [knowledge-lite-consumer §11](knowledge-lite-consumer.md#11-first-enrollment-from-a-fresh-install-to-available).
- **Repin** asks for fresh words after showing the anchor file's fingerprint;
  with `anchors` in the document the key ids and threshold change with the
  keys ([trust repin](trust-repin.md#replacing-the-anchor-with-the-keys)).
- **Revocation acceptance** asks nothing: the signed list is the authority
  and only withdraws ([revocation](revocation.md#accepting-a-list-on-a-node)).
- Enrollment, repin and revocation acceptance run in a child process that has
  become `azcommission` (the commissioning daemon's account and groups); they
  hold the commissioning lock, so a second one at the same time is refused
  (`busy`), never queued.
- Each prints one JSON object (or, for a repin, `Trust anchors replaced;
  generation N.`) and exits 0 only when the change was made, is durable,
  **and** its records reached auditd. `audit_complete: false` with a change
  made means the outcome record is missing: the change stands; the request
  record is in the chain.
- **In force but not fully recorded.** A failure after the commit point is
  read back and reported as such, never as a refusal: enrollment
  `durability: unsynced`, repin `state: pointer_unsynced` or
  `ledger_incomplete` -- the change is in force; **do not repeat it**.
  `enrolled: null` / `state: unknown` means the trust root could not be read
  back: inspect it before anything else. These cases exit 1.

**When auditd is not running.** `knowledge-import` prints `outcome: refused`,
`refused: audit_unavailable`; `trust-enroll` and `knowledge-revocation-accept`
print `code: audit_unavailable`; `trust-repin` prints `Trust replacement
refused or interrupted.` Nothing in the store or the trust root has changed.
`azazel-auditd-loop.service` is not restarted in the same boot: a
`systemctl start` re-runs the activation pass, which then fails closed while
other granted units run
([§10.2 M-5](activation-observe-baseline.md#102-residual-risks)). Check the
chain (`audit.verify`, or `azazel-nexus status`), fix the cause (capacity,
a broken chain), and reboot; the next pass grants it again.

**When a command was interrupted.** An enrollment stopped before it wrote
`trust.json` leaves files no reader trusts (status `trust_unreadable`): run
the same `trust-enroll` again; it replaces exactly that residue. A repin or
revocation acceptance either moved the trust pointer or the list, or did
not; read `azazel-nexus status` (Knowledge Lite reason), the chain's last
`knowledge.lite.trust_*` / `knowledge.lite.revocation_*` record and, for a
repin, `/var/lib/azazel/state/commission/commission.jsonl`, then repeat the
command if nothing was promoted. An import stopped mid-way is the daemon's
own recovery ([consumer §7](knowledge-lite-consumer.md)).

## Observe-only Edge Core unit

`azazel-edge-core.service` is shipped masked and preset-disabled, runs as
`azedge`, and belongs to the existing `EDGE_BASELINE` activation tier.
`azazel-edge-probed.service` remains a supporting one-shot observer; it reads
the payload's running state and never starts it. See
[Edge package verification](edge-package-verification.md#the-edge-core-payload-unit-i0)
for fixed paths, posture, deployment-specific Suricata read permissions, and
the unchanged first-start readiness limitation. Intake is implemented in I1.

`azazel-edge-intaked.service` is the supporting receive-only Edge findings
listener, running as `azintake`, masked and preset-disabled. It writes bounded
private evidence under `/var/lib/azazel/edge-intake`, a reader-group incident
chain under `/var/lib/azazel/edge-incidents`,
and operator-readable liveness under `run/edge-intake-status/status.json`.

`azazel-incident-explaind.service` is the supporting local incident explainer,
running as `azexplain`, masked and preset-disabled. It reads the incident
chains as `azincident-read`, asks M.I.O. and Knowledge over their
explainer-only local listeners (`mio-advise`, `knowledge-read`), forwards
incident records to auditd's `audit-submit` listener, and stores bounded explanations/cursor state privately under
`/var/lib/azazel/incident-explain`. Liveness is operator-readable at
`/var/lib/azazel/run/incident-explain-status/status.json`. It grants no Edge
control or enforcement authority; optional advisory failures never stop Edge.
See [integration loop I2](integration-loop.md#i2--explanation-explain--implemented)
for privacy, deadlines, rate/retention limits and fixed refusal codes.

**Upgrading to the explainer-only listeners (#213 O1).** The explainer no
longer holds `azazel-operator`. auditd and M.I.O. entry each bind a second
listener for it, in the `run/audit-submit` (`azaudit-submit`) and
`run/mio-advise` (`azmio-advise`) leaves. `azazel-knowledge-lited` and
`azazel-commissiond` also carry `azaudit-submit` (as do root's trust
transactions, narrowed to `azcommission`, ADR-0008), and auditd lets each
record only its own Knowledge Lite import, revocation or trust events (P4; see
[integration loop I2](integration-loop.md#i2--explanation-explain--implemented)). The installer creates the groups,
the leaves and the units' new `ReadWritePaths`. An upgraded runtime on a node
where install.sh was not re-run refuses to start auditd and
`azazel-mio-entryd` with `SocketMisconfigured` naming the missing group or
leaf, before it binds anything or reports READY. To upgrade:

1. Re-run `packaging/install.sh` (idempotent; existing accounts, groups and
   data are kept).
2. `systemctl daemon-reload`.
3. Restart `azazel-auditd.service` and `azazel-mio-entryd.service`, then
   `azazel-incident-explaind.service`.

Operators' sockets, leaves and group membership do not change. Nobody is
added to the two new groups; only the explainer unit carries them.

**Upgrading to the audit status snapshot (#211).** auditd writes its capacity
snapshot into a new leaf, `run/audit-status` (`2750 azaudit:azazel-operator`),
granted by a new optional `ReadWritePaths=-/var/lib/azazel/run/audit-status`
in `azazel-auditd.service`. Unlike the listeners above, a missing leaf does
not stop auditd, which is bootstrap-critical: the `-` lets systemd start the
unit without the directory, and auditd logs `azazel-auditd: cannot write
.../audit-status/status.json` once and serves without the snapshot, and
status shows `audit: unknown`. (The same `unknown` appears for an operator
not in `azazel-operator`, who cannot read the leaf.) To enable it, re-run `packaging/install.sh`,
`systemctl daemon-reload`, and restart `azazel-auditd.service`.

For `chain_broken`, the explainer latches closed across polls, days and restarts.
Status shows `inspect_incident_chain_then_remove_cursor_and_restart`. Stop
`azazel-incident-explaind.service` before recovery. Inspect the incident segment
named by `/var/lib/azazel/incident-explain/cursor.json`, its byte offset and
sequence/hash, the adjacent retained segments, and `retained-boundary.json`.
Check for missing segments, truncation, changed hashes and an incomplete final
line; compare against intake's own status and storage health. Preserve suspect
files for investigation and restore a valid chain or validated retention boundary
before resetting the reader. Do not edit ledger lines to bypass verification.

After resolving the cause, remove only
`/var/lib/azazel/incident-explain/cursor.json` and restart the explainer. This
clears its latch, pending work, remembered severities and counters, but preserves
explanation records. With a missing cursor it verifies retained history and
seeds at the current end; it does not replay the previous 14 days. If integrity
is still broken it latches again. First installation uses the same seeding rule.
A checkpoint from the earlier I2 format containing full pending transitions is
refused at startup; inspect it and use this reset procedure after upgrading.

**No new explanations for about a minute after a restart.** When the
explainer restarts with a checkpoint (`cursor.json` present), it treats the
rolling six-per-minute budget as fully used and waits 60 seconds from startup
before the next explanation attempt, severe incidents included; a restart
cannot reset that budget. During the wait the explainer's `status.json`
(`/var/lib/azazel/run/incident-explain-status/status.json`, or
`azazel-nexus status --json`; the text `status` omits `pending` and
`last_explained_at`) shows `pending` rising (or unchanged) and
`last_explained_at` not advancing, and this is expected. A handoff exported
meanwhile with sudo reports the AI assessment of an incident that has no
recorded explanation yet and whose recent row is still `pending` as
`explanation_pending`; an incident already explained keeps showing its
recorded explanations. Only explaining stops:
ingest, checkpoints, the recent list, close handling, audit forwarding and
status writes continue;
recorded explanations are not altered by the restart, and recent rows keep
updating from new transitions. A first start or a start after the cursor reset
above has no checkpoint and does not wait. If `pending` stays above 0 and
`last_explained_at` does not advance well beyond a minute, the cause is
something else: check that status's `written_at` is still fresh (the unit's
state and journal), `storage_failed`, and `refused` (the text `status` does
not list every code) for `explanation_segment_full` or `stale_skipped`. (An
unavailable M.I.O. does not produce this picture: the explainer still records
an explanation without content. A broken chain stops ingest and shows as
`chain_broken` with the recovery hint above.)
Status carries no restart time or remaining wait, so none is shown.

**Rolling the explainer back past #392.** From #392 the checkpoint's pending
entries carry Edge evidence pointers (digests and receive instants), and
explanation records carry `evidence` and `mio.provenance`. The release before
it refuses both: its explainer stops at start with `cursor_refused`, and its
readers refuse the new records. There is no backward compatibility, so do not
use the cursor reset above for a rollback: it would drop every queued
explanation. Instead, with the new release still installed:

1. Drain. While status (`/var/lib/azazel/run/incident-explain-status/status.json`)
   shows `pending` above 0, let the explainer run (it takes at most six entries
   a minute). Once it shows `0`, stop `azazel-incident-explaind.service` and
   decide on the stopped checkpoint itself, not on status (new incidents can
   be queued between the status you read and the stop):

   ```sh
   sudo systemctl stop azazel-incident-explaind.service
   sudo /opt/azazel-nexus/venv/bin/python -I -c 'from azazel_nexus_runtime.incident_explaind import pending_pointers as n; print(n("/var/lib/azazel/incident-explain/cursor.json"))'
   ```

   It prints how many pending entries still carry pointers, and changes
   nothing. `0`: the earlier release reads the checkpoint unchanged. (Status
   is also rewritten at shutdown after the last checkpoint, but the
   checkpoint is what the earlier release reads.) Otherwise start the service
   again and repeat, or convert (step 2).
2. If it does not drain (new incidents keep arriving, or `storage_failed`),
   convert the stopped checkpoint. This keeps every queued entry and removes
   only its pointers, keeps the original as `cursor.json.pre-rollback` with the
   same owner and mode, and writes nothing if the checkpoint is refused:

   ```sh
   sudo systemctl stop azazel-incident-explaind.service
   sudo /opt/azazel-nexus/venv/bin/python -I -c 'from azazel_nexus_runtime.incident_explaind import checkpoint_for_previous_release as c; print(c("/var/lib/azazel/incident-explain/cursor.json"))'
   ```

   It prints how many entries lost their pointers. Those incidents are then
   explained by the earlier release without evidence references. It never
   replaces an existing `cursor.json.pre-rollback`: a run interrupted after
   saving the backup goes on (the backup holds this very checkpoint), and any
   other backup refuses the run with `rollback_backup_exists`. Move an old
   backup aside yourself, after checking it, before converting again.
3. Install the earlier release and start the explainer. Explanation records
   written by the new release stay in the ledger. The earlier release's
   explainer only appends to it, but its handoff package skips each such
   record and reports the ledger as `record_refused`; roll forward to read
   them again.

**Rolling the explainer back past the technique past reference (to `9fd28b9`).**
Recent rows and checkpoints may carry a row-level `technique_past_reference`
(DESIGN-D53); `9fd28b9` refuses it at start (`cursor_refused`). With the new release
installed, stop `azazel-incident-explaind.service`, then convert the stopped
checkpoint (one pass, one backup `cursor.json.pre-rollback`, never replaced; an
interrupted run resumes):

```sh
sudo /opt/azazel-nexus/venv/bin/python -I -c 'from azazel_nexus_runtime.incident_explaind import checkpoint_for_release_before_past_reference as c; print(c("/var/lib/azazel/incident-explain/cursor.json"))'
```

It prints how many rows lost the key and changes nothing else. To go further back to
`74a6189`, do **not** run this first: the backup it leaves makes the next conversion stop
with `rollback_backup_exists`. Restore the backup over the checkpoint and run the
`74a6189` conversion below alone; it now drops `technique_past_reference` too.

**Rolling the explainer back past the Full-node trace (to `74a6189`).** On a
node where an older build had an observation rule in place, checkpoints and
recent rows carry a row-level
`full_node_trace` and a nested `query_origin`; the release at `74a6189` (the one
before this change) refuses both: its explainer stops at start with
`cursor_refused` and its readers read the snapshot as `None`. The target of
this rollback is `74a6189`; roll back only to it. With the new release still
installed:

1. `sudo systemctl stop azazel-incident-explaind.service`
2. Convert the stopped checkpoint (a function separate from the #392 conversion
   above; it changes nothing else, and pending entries are untouched):

   ```sh
   sudo /opt/azazel-nexus/venv/bin/python -I -c 'from azazel_nexus_runtime.incident_explaind import checkpoint_for_release_before_full_node_trace as c; print(c("/var/lib/azazel/incident-explain/cursor.json"))'
   ```

   It prints how many recent rows lost either field. The original is kept as
   `cursor.json.pre-rollback` (owner and mode kept). An existing backup is never
   replaced, and this conversion (unlike the one above) does not resume: any
   existing `cursor.json.pre-rollback`, identical or not, refuses the run with
   `rollback_backup_exists`; move it aside yourself. Nothing is written if the checkpoint is refused.
3. Install `74a6189` and start the explainer. It rewrites `recent.json` and
   the ui copy from the converted checkpoint after it starts; until then the
   earlier ui reads the snapshot as `None`.

The ledger keeps the original records; the conversion leaves no record of
itself. The earlier release cannot read the new records either (as for #392),
so while it runs the Full-node facts of those incidents can be read neither in
the ui nor with the CLI. This build writes no new Full-node facts and no longer
shows the ones an older build recorded (ADR-0013): it accepts them, keeps them
in the ledger as written and drops them from each row it rebuilds. The two
conversions above stay for a rollback from a checkpoint that still holds them.

Normal retention overtaking a cursor reports `cursor_overtaken` and resumes from
the oldest retained segment without operator reset. Outage replay drops `opened`
transitions older than one hour (`stale_skipped`). A valid segment-full marker
reports `incident_segment_full`; a torn final line reports
`ledger_tail_incomplete` and waits for completion without advancing its cursor.
When the intake instead cuts a tail torn by a power cut at its next start
(`ledger_recovered` on the status intake line), the explainer reads on past
the `edge.incident.ledger_recovered` record; see
[the torn tail recovery](integration-loop.md).
These counters describe missing context, not Edge control or enforcement.

See [integration loop I1](integration-loop.md#i1--intake-detect--understand).


### Reading the integrated loop (I3)

`azazel-nexus status` now includes `edge loop:` after the five-axis integration
view. Intake/explainer snapshots degrade independently to unavailable or stale
(over 30 seconds); a quiet explainer's unchanged snapshot may become stale.
Use the existing Edge probe to assess the payload itself. Status also shows
accepted/explained counts, refusal counters, storage failure, last advisory
availability, `audit_forward_dropped` (delivery gave up or queue full) and
`audit_forward_refused` (auditd refused the record). A chain break shows
`inspect_incident_chain_then_remove_cursor_and_restart`; follow the recovery
procedure above before removing any cursor.

The explainer keeps the recent window it publishes inside the 256 KiB bound of
`recent.json` (Issue #427). When a change would take the window over the bound,
rows are reduced in a fixed order until it fits: first the row whose explanation
just settled, then the other rows from the oldest, in the list's order (last
seen, then first seen, then incident ID). A reduced row shows its explanation
as `unavailable` with the failure code `status_write_failed`. Pending
rows are not reduced, and a new incident is always added to the list. Only the
published window changes: the explanation ledger keeps every record, and
`sudo azazel-nexus handoff export --incident <id> --output-dir DIR` (run as
root) shows the ledger's explanation and guidance in full, subject to the
package's own withholding rules. An operator's export reads the snapshots only
and reports the ledger as `not_readable_by_principal`. The UI cannot read the
ledger and shows the reduced row. The `refused.status_write_failed`
counter adds up failed writes of the public files, polls in which the window
could not be written, and reduction passes (one per pass however many rows it
changed). An older build's slow analysis in a row is read and not shown
([ADR-0016](adr/0016-remove-local-model-path.md#older-records)). None of this
calls for removing the cursor. Only a window that still exceeded the bound with every row reduced would
refuse a new incident (`refused.transition_refused`) or latch `storage_failed:
true`, and the row limits rule that out today (twenty fully reduced rows with the
largest traces measure about 30 KB). If the window latches `storage_failed:
true`, follow the cursor removal procedure for `chain_broken` above. A refused new
incident alone (the window unchanged, no latch) needs no cursor removal: the ledger
and the handoff still hold it.

The explainer's operator leaf also contains `recent.json` with up to 20 recent
incidents; status renders five. Rows show pseudonymous ids, open/closed state,
severity/count, technique ids, sanitized summaries and knowledge citations.
`Edge would isolate (observe-only, not executed)` records the decision Edge
reported. Closing an incident does not imply an action was executed. Missing
or malformed recent snapshots show unavailable while other sections continue.

Auditd accepts only azexplain's bounded incident openings, severity escalations
and closes. The existing audit verifier accepts these events. Audit forwarding
uses a separate worker, a 256-entry memory queue and 2 s exchanges. Transport
failures are retried after 0.5, 1 and 2 s and then dropped; a refusal from
auditd is dropped at once and counted separately (`audit_forward_refused`);
that includes `rate_limited`, auditd's per-writer rate and daily limits, which
normal operation never reaches. A rising `audit_forward_refused` together with
`audit.rate_limited` records in the chain means the explainer is writing far
more than the intake budgets allow: inspect it before anything else. auditd
never deletes segments; when the chain reaches 1 GiB or its filesystem has
less than 1 GiB free it logs `audit chain capacity warning` to the journal once
a day, and `audit.verify` reports `capacity` (see `docs/integration-loop.md`,
"Audit chain limits"). `azazel-nexus status` shows the same reading as the
`audit:` health line, from auditd's snapshot
`/var/lib/azazel/run/audit-status/status.json` (rewritten every 60 s; stale
after 300 s). `audit: ok -- WARNING: capacity warning (...)`, also listed
under `next:`, means the chain or its filesystem crossed a threshold. It is
not a failure: nothing is deleted, by policy; see "Audit chain retention"
above for what each reason asks of the operator.
`audit: FAILED` means that the chain did not verify at auditd's start, or
that auditd found it broken while running (#458); either way appends are
refused until a restart whose full verification succeeds. `audit: unknown` means no readable snapshot (auditd not
running, or install.sh not re-run after the upgrade that added the leaf) or a
stale one.

**Audit write failures while running (#467).** An I/O fault on a daemon's own
ledger (`AuditUnavailable`: the file cannot be opened, written, synced or read)
no longer ends auditd, entryd or referenced. A request whose record cannot be written is answered as
follows, per daemon: auditd, entryd and referenced refuse it with the
fixed `VERB_UNAVAILABLE` (`ledger`) (entryd also when the chain cannot be read
before the append, for example when the retained segments cannot be listed). `ledger` is the detail the daemon
keeps for its own refusals; on the socket the caller sees only `verb_unavailable`. A refusal is still sent when its own
record cannot be written (it is counted as unrecorded); diagnostics keep
answering: auditd's `audit.verify` (with `unavailable: true` when the ledger
cannot be read), entryd's `mio.remote.opt_in.status` (an `audit` key; a
record is owed -- an outcome still unknown, or an operation done whose record
is not yet written -- when `audit.audit` reads `owed`. The key may also carry
`withdrawal_record`, the start's check of the latest record (#471), when its
`state` is `owed` (no reason), `unverifiable` (with a reason) or
`not_applicable` (the latest record is not a withdrawal), or whatever the state
when malformed candidates were counted (then `recorded`, `present` or `none`
can show too). `withdrawal_record` is left out when the start check found the withdrawal
`recorded`, `present` or `none` and counted no malformed candidates; when it is
there, `audit.audit` is there too. A record owed with no such start result shows
`audit.audit` alone. The key's
presence alone does not mean a record is owed. While an opt-in grant is `unsettled` (#468) that reply keeps
its own shape, without the key). referenced has no diagnostic verb. Three cases are told apart:

* Nothing was written (the open or the write failed, a partial line was cut
  back). The request is refused. If nothing had been done yet, the next request
  writes normally. If the operation had already been done (a send, a
  withdrawal, an inference whose record comes after it), its record is owed:
  it is written once as `audit.late_record` before anything else that needs a
  record. The daemon tries at each chance it has (a request, a diagnostic,
  entryd's tick), and a request that needs a record is refused while it cannot
  be written. Narrowing never waits on a record: entryd's withdrawal is done,
  and its own record is owed in turn; a withdrawal's reply is the fixed refusal
  while that record cannot be written.
* A complete line was written but could not be synced, or a partial line could
  not be cut back, or (entryd's route ledger) the line was written and synced
  but the new day's directory sync or the retention after it failed: the
  outcome is *unknown*. Nothing that needs a record goes on
  -- no new append, no retry of the same line, no repeated operation -- until
  the daemon has settled it: it reads its ledger again and compares the
  sequence, previous hash and recomputed event hash with the line it wrote. The
  line is `present` (it is the last record and the file ends at a line
  boundary) or `absent` (the last record is the one before it); anything else
  is a broken chain, as is a last line without its newline. A tail that merely
  moved on is never taken as this daemon's line. For a ledger split by day
  (auditd, entryd's route ledger) the head before the file is derived again the
  way an append derives it, and a line that starts a file must follow it: a lost
  predecessor is a break, and a head that cannot be derived (a segment at or
  before entryd's retention boundary, an unreadable file) leaves the outcome
  unknown. A break found while settling is the #458 state: no settling and no
  append until a restart verifies it (diagnostics such as auditd's
  `audit.verify` still read it).
  When the line is `present`, or `absent` and its operation was already
  performed, the daemon appends one record: `audit.outcome_settled` (the
  sequence, the event hash, the outcome and whether the operation had been
  performed; an `absent` one carries the event as `late_event`). A line that is
  `absent` for an operation that was never performed owes nothing, and no
  record is written. A settlement record that was written and synced is
  complete; it is read back as the head only when its own outcome is unknown.
  Only then are records served again.
* The fault persists and the ledger cannot be read: the outcome stays unknown,
  requests that need a record are refused, diagnostics say so. If the ledger
  cannot be read at start (`AuditUnavailable`), the daemon does not start; that
  is the supervisor's to retry, and no diagnostic socket is up.

**What the daemons do, and what they cannot.** A request carries no
identifier that says "this is the same request again", so a request that
arrives after the ledger has been settled cannot be told from a new, legitimate
one. The contract is therefore:

* While an outcome is unknown, a request that needs a record is stopped (the
  ledger is not appended to, and nothing new is done). Work that narrows
  (entryd's withdrawal, a revocation, a release) is not stopped: it is done, and
  its record is owed.
* The daemon does not redo an operation or rewrite a line by itself as part of
  settling the audit: it settles first, then goes on. (This is about the audit
  settling only. entryd's retry that closes a grant it could not confirm closed
  -- `_close_durably`, #468 -- is a separate, existing safety behaviour that
  narrows; it is not an audit retry and is unchanged.)
* One operation is recorded by one thing, by what the settling found:
  * the line is `present`: the line itself is the record. The
    `audit.outcome_settled` that follows only names it (sequence, hash,
    `performed`); it is metadata about that line, not a second record of the
    operation;
  * the line is `absent` and the operation had been performed: an
    `audit.outcome_settled` that carries the event as `late_event` (it is the
    record);
  * nothing could be written at all (not even a line of unknown outcome) for an
    operation already performed: one `audit.late_record`;
  * the line is `absent` and the operation was never performed: no record, and
    nothing owed.
* After settling, the same request again is a new request: it is done again and
  recorded once. The reply says what happened, so that the caller can decide
  whether to ask again: the refusal of a withdrawal (`verb_unavailable` on the socket, `ledger` inside the daemon) means that the withdrawal may be in force
  (read `mio.remote.opt_in.status`). Such a result is not returned as if it were
  recorded: referenced returns no result.
* An idempotency key in the frame would close this, and it changes the frame; it
  is proposed as a separate issue and is not done here.

Two best-effort helps, neither of them a guarantee. The first is an exception
to "a resend after settling is a new request", and only auditd has it: auditd
is the ledger's own writer and its callers retry, so it answers a resend from
what it already settled. auditd keeps the lines it settled as `present` by caller and by the bytes of the event, and answers a
resend of that event with the line (sequence, event hash) instead of appending
it again. The table holds the newest 64 only and lives in the process: a
restart empties it, and an older entry is dropped first. It does not apply when
the `occurred_at` check refuses the resend first (a new day's segment, or past
the clock tolerance). That is the same standing as the existing "lost
acknowledgements can duplicate events". A playbook selection is recorded before
it is used: if its line is of unknown outcome it is held aside, adopted without
a second line when settling finds it, and recorded again when it is absent.

What the settlement proves, and what not: the line was found, by its
sequence and hash, in the file it was written to, and its record was written
and synced. That a line is visible after a failed sync does not prove it
reached the disk (on Linux a later fsync need not report the lost pages). If a
power loss then drops the settled line but keeps later ones, the next start's
full verification finds the gap and refuses (`AuditChainBroken`) when it can
read the ledger: a detected break, not a silent loss. Not tested on real power
loss.
Queue overflow, exhausted retries and clean-shutdown abandonment count as
audit drops (`audit_forward_dropped`). Crashes can lose
queued work; lost acknowledgements can duplicate events. Explanations and
ledger reads continue through an audit outage. `recent.json` is a projection,
not a replacement for either verified ledger.

**When the result is unknown: what can be checked, and what not to resend
(#470).** Requests carry no identifier, so a resend cannot be told apart from a
new request, and none is added: a resend is a new operation. The one exception
is auditd's answer from an existing line (below). What each case allows:

* *A `mio.remote.opt_in.set` reply that did not arrive* (EOF, timeout, dropped
  connection), or one that says `unsettled`. Checkable: `mio.remote.opt_in.status`
  (the state now, not the lost reply), and a `withdraw` that returns success
  (the withdrawal record is committed; with `drained: true` also no sender on
  the old generation is left). Do not resend the `set`: entryd may already
  hold it (a received request is not cancelled when the caller stops waiting)
  and process it later. Do not take `status` no longer reading `unsettled` as
  closed. A `withdraw` that succeeds confirms the withdrawal is committed (and,
  with `drained: true`, that no sender on the old generation is left). It does
  not stop a `set` sent earlier: one that entryd processes after the
  withdrawal is added to the state then, and if it completes the four
  prerequisites with others the grant opens again. Read `status` after the
  withdrawal, and do not resend a `set` whose reply you could not confirm.
* *A `withdraw` refused with `ledger`* (the socket shows `verb_unavailable`).
  The withdrawal may be committed although its record is not. Checkable:
  `status`. Repeating `withdraw` is safe -- it narrows; it moves the generation
  on, except at the generation ceiling, where it writes the same generation --
  and its success is the confirmation.
* *A daemon's audit write whose outcome is unknown* (requests refused with
  `ledger`). Checkable, where the daemon has a diagnostic (listed above):
  auditd's `audit.verify` (its own ledger only), entryd's `status` (an `audit`
  key while a record is owed, not while an opt-in grant is `unsettled`).
  referenced has none; its refusals are the only sign. Do not resend an operation that
  sends something out or widens a permission in the expectation that it is
  deduplicated: once the outcome is settled a resend is a new request, judged
  and recorded again.
* *Audit forwarding duplicates (known limitation).* incident_explaind
  forwards its audit records to auditd and, when a reply is lost (connection
  failure, timeout, EOF, a malformed reply) or auditd refuses with
  `read_deadline`, sends the same record again, up to three more times (four sends in all);
  every other refusal, `verb_unavailable` included, is dropped, not resent. auditd answers a
  resend from its existing line, with no new line and no further cost, when
  it matches one of the last 64 records it settled `present` (same writer
  uid, same canonical event, within the process, after the time checks that
  run first). Otherwise, when the first line did land and the resend passes
  the checks and is admitted too, it spends another rate token (taken at
  admission); if its line is then written, or later settled `present`, the
  same record is in the chain twice and the day's count is taken again. Equal content
  (`incident_id`, `occurred_at`) marks a candidate duplicate, not a proven
  one: an operation repeated on purpose looks the same. Count raw records and
  aggregated ones separately.

### Firmware and Secure Boot updates on a TPM-bound node

The commissioning volume is unlocked at boot by the TPM, sealed to SHA-256
PCR 4, 7, 8 and 9
([commissioning storage at boot §6.2](commissioning-storage-at-boot.md#62-enroll-and-install-the-mount-entries)).
Any update that changes what those PCRs measure leaves the volume locked on
the next boot. PCR 7 covers the Secure Boot variables, so a signature
database (`db`), forbidden database (`dbx`), `KEK` or `PK` update changes it
even when no boot binary changes. A UEFI firmware (capsule) update can change
PCR 4 or 7 as well.

On the pilot (2026-12-12), fwupd had written a Secure Boot `db` update
("UEFI CA", 2011 to 2023) that waited for a reboot. The next boot measured
the new database into PCR 7, the TPM refused to unseal the volume, and the
activation pass granted nothing (every unit withheld for
`health_not_established`). The node was safe, but the defence was off until
the owner re-enrolled the TPM.

#### Symptom

- The activation pass grants nothing. `azazel-nexus status` shows
  `granted 0` under *activation pass*, and the commissioning record is
  `inaccessible`.
- Status and the UI show this next action first, whenever `/etc/fstab` names
  the commissioning mount and nothing is mounted there:

  > コミッショニングの暗号化領域が開いていません。ファームウェアや Secure Boot の更新のあとなら、TPM の測定値が変わった可能性があります。管理者がローカルのコンソールでパスフレーズを入力し、TPM を結び付け直してください（運用手順書「Firmware and Secure Boot updates on a TPM-bound node」）。

  The line is a hint from two `stat` calls and `/etc/fstab`. It feeds no
  decision and does not say why the volume is locked; the checks below do.

#### Confirm the cause

Set `device` to the verified `/dev/disk/by-uuid/<commissioning-LUKS-UUID>`
path, as in §6.2. Keep the output of these commands off shared evidence:
it can carry storage and TPM identifiers.

1. The unseal failure in this boot's journal:

   ```sh
   sudo journalctl -b -u 'systemd-cryptsetup@azn\x2dcommissioning.service'
   ```

   A changed measurement shows `Failed to unseal secret using TPM2:
   Operation not permitted`, followed by the unit failing after
   `token-timeout`. A missing or disabled TPM reads differently; treat that
   as the "TPM missing or disabled" case of
   [HG-08](commissioning-storage-at-boot.md#64-hg-08-acceptance), not as this one.
2. What fwupd changed:

   ```sh
   sudo fwupdmgr get-history
   ```

   Look for a UEFI firmware, `db`, `dbx` or `KEK` entry whose time falls
   before this boot, in the state *needs reboot* or *success*.
3. The policy the volume is sealed to:

   ```sh
   sudo cryptsetup luksDump "$device"
   ```

   The `systemd-tpm2` token lists `tpm2-pcrs: 4+7+8+9` in the `sha256` bank.
   The sealed values are not shown (only a policy hash), so compare the
   event log instead: `sudo tpm2_eventlog
   /sys/kernel/security/tpm0/binary_bios_measurements` shows the PCR 7
   `EV_EFI_VARIABLE_DRIVER_CONFIG` entry for `db` (or `dbx`, `KEK`) with
   the new content. It must match the update fwupd reported.

If the journal shows the unseal failure but no authorized update explains
the change, do not re-enrol. Follow
[§6.3](commissioning-storage-at-boot.md#63-recovery-and-authorized-updates):
keep the node locked and inspect offline.

#### Recover

Only the owner (or the operator holding the recovery passphrase) does this,
at the local trusted console. It is never automated: no Nexus unit, script
or installer step re-enrols the TPM, and none stores the passphrase.

1. Confirm the cause as above. The measurement change must be the
   authorized update.
2. Replace the TPM2 enrolment on the current boot, keeping the passphrase
   slot. The command prompts for the passphrase:

   ```sh
   sudo systemd-cryptenroll "$device" --tpm2-device=auto \
     --tpm2-pcrs=4:sha256+7:sha256+8:sha256+9:sha256 --wipe-slot=tpm2
   ```

3. Check `cryptsetup luksDump "$device"` again: exactly one `systemd-tpm2`
   token, PCRs `4+7+8+9`, `sha256`.
4. Reboot normally. The TPM unlocks the volume without input, and the
   fresh activation pass grants the approved units. On the pilot that was
   11. The boot where the volume was locked grants nothing even if the
   volume is opened by hand afterwards
   ([§6.3](commissioning-storage-at-boot.md#63-recovery-and-authorized-updates)).

Re-enrolling binds the volume to whatever this boot measured. That is why
step 1 comes first.

#### Prevent it

`packaging/install.sh` warns when a crypttab entry unlocks with the TPM and
`fwupdmgr get-history --json` reports a device in the *needs reboot* state
(or when that history cannot be read). The installer continues. Nothing
stops, disables or reconfigures fwupd. The same check runs by hand at any
time:

```sh
sudo python3 -IS tools/firmware_update_check.py check /
```

It prints `tpm_bound fwupd_needs_reboot <count>` and exits 1 when a reboot
would apply a pending update. Run it before any planned reboot.

Before a firmware, `db`, `dbx`, `KEK` or `PK` update on a TPM-bound node,
pick one of these. The choice is the owner's; this document does not
make it.

| Option | What happens | Cost |
| --- | --- | --- |
| A. Stage, then re-enrol after the first boot | Confirm the recovery passphrase first. Apply the update in a maintenance window. The first boot stays locked and grants nothing. Re-enrol as in *Recover*, then reboot. This is the procedure in [§6.3](commissioning-storage-at-boot.md#63-recovery-and-authorized-updates). | Defence off from the first boot after the update until the reboot after re-enrolment. Needs a person at the console. Works with the boot chain and PCR policy as they are. |
| B. Predicted policy with `systemd-pcrlock` | Enrol with `systemd-cryptenroll --tpm2-pcrlock=` against a policy that `systemd-pcrlock` builds from the event log and recorded components. Lock the new Secure Boot state (`systemd-pcrlock lock-secureboot-policy`) after fwupd writes the variable and before the reboot, so the next boot is already allowed. | Not rehearsed. Whether pcrlock covers the GRUB measurements in PCR 8 and 9 this policy relies on has not been checked, and the tool's maturity on Debian 13's systemd must be confirmed. A new enrolment procedure and HG-08 cases are needed. |
| C. Signed PCR policy | Enrol with `--tpm2-public-key=` and `--tpm2-public-key-pcrs=`, so any boot whose measurements carry a signature from the owner's key unlocks. | Needs a unified kernel image measured by `systemd-stub`, which replaces the Debian shim, GRUB, kernel and initrd chain the pilot uses. A boot-chain change and a signing-key custody decision. Binding PCR 7 beside the signed policy brings back the problem above. |

Not listed as options: changing the PCR selection (for example dropping
PCR 7) and turning fwupd off. Both are owner decisions about the security
of the node, not procedures.

### Retiring a pre-first-light Deception Lite install

Deception Lite was removed on 2026-12-02
([ADR-0012](adr/0012-remove-deception.md)). A host that ran an older build may
still carry what that build installed for it, and a unit can stay loaded or
running, and a firewall table can stay in the kernel, after its files are
gone. This build does not manage any of it, so `packaging/install.sh` refuses
to install over it and the activation pass reports the node unhealthy
(`retired_deception`) and grants nothing. Both name what they found, by fixed
labels; to list it yourself, as the installer does:

```
sudo python3 -IS tools/retired_residue_live.py --live /
```

`--live` also asks the running systemd (`systemctl show`) and the kernel's
ruleset (`nft list tables`). The Edge-directed decoy of
[ADR-0029](adr/0029-edge-directed-decoy.md) uses the same table name; its
table is not residue, and the check tells the two apart by the table's
comment and chains ([deception](deception.md#residue-d7)). The activation pass, at boot, checks the files,
the running units' cgroups, the kernel's interfaces and AppArmor profiles,
and the firewall configurations a loader would read; it does not run tools.

**Reusing such a host is supported only through this procedure: retire, reboot,
and a clean `--live` check.** A location that cannot be examined counts as a
finding (`...:unverifiable`), and so does a live answer that is missing,
incomplete or malformed. Whether a host once ran an older build cannot be told
from what is left on it, so this holds on every host, a freshly installed OS
included: **a running systemd and the `nft` tool (Debian package `nftables`)
are preconditions of `packaging/install.sh`**. Where the check cannot be
passed, or its result cannot be trusted, reinstall the operating system and
install `nftables` before running the installer.

Nothing is removed automatically. Retire it by hand, as root, in this order,
and do **not** delete the decoy's evidence: `/var/lib/azazel/edge-intake/decoy-evidence/`
and `/var/lib/azazel/edge-intake/decoy-refusals.jsonl` are audit evidence.
They are not residue, this build never reads or removes them, and they never
block an install or a pass.

1. Stop and disable the units, then keep them masked while you work:

   ```
   systemctl stop azazel-decoyd.service azazel-decoy-netd.service \
       azazel-decoy-verify.timer azazel-decoy-verify.service azazel-decoy-nsd.service
   systemctl mask azazel-decoy-nsd.service azazel-decoy-netd.service azazel-decoyd.service \
       azazel-decoy-verify.service azazel-decoy-verify.timer
   ```

2. Remove what the namespace unit built, if it is still there:
   `ip link delete az-decoy-host0`, `ip netns delete azazel-decoy`, and
   `nft delete table inet azazel_decoy`. Each may report that the object does
   not exist; that is fine.
3. Unload and remove the AppArmor profiles: for each of `azazel-decoy-nsd`,
   `azazel-decoy-netd`, `azazel-decoy-verify` and `azazel-decoyd`,
   `apparmor_parser -R /etc/apparmor.d/<profile>` and then delete that file.
   A child profile left in the kernel goes with a reboot.
4. Move the decoy's private state aside instead of deleting it:
   `mkdir -m 0700 /var/lib/azazel/retired-deception` and move
   `/var/lib/azazel/decoy` and `/var/lib/azazel/run/decoy-intake` into it.
5. Delete the unit files and their links: `azazel-decoy-nsd.service`,
   `azazel-decoy-netd.service`, `azazel-decoyd.service`,
   `azazel-decoy-verify.service`, `azazel-decoy-verify.timer` and
   `azazel-decoy-trip.target` from `/usr/lib/systemd/system/`, together with
   any mask link or `<unit>.d/` drop-in under `/etc/systemd/system/` and
   `/run/systemd/system/`; then `systemctl daemon-reload`. Delete the wrappers
   `/usr/libexec/azazel/az-decoy-netd` and `/usr/libexec/azazel/az-decoyd`.
6. Remove the account: `userdel azdecoy` (and `groupdel azdecoy` if the group
   remains). Files it still owns are the ones moved in step 4.
7. Reboot. That clears any grant marker under `/run/azazel-activation/granted/`
   and anything still loaded in the kernel.
8. Run the detection above, with `--live`, again. It must print nothing. Then
   run `packaging/install.sh`, which runs the same check before it writes.

If you had added `/etc/sysctl.d/60-azazel-decoy.conf` yourself for the decoy
network, remove it as well; the product never installed it. The same goes for
any `inet azazel_decoy` table written into `/etc/nftables.conf`,
`/etc/nftables.d/` or an iptables rules file: the product never persisted the
table, and the check refuses a configuration that would load it again.

### Retiring a pre-first-light Knowledge Context install

The full-node Knowledge Context broker, its observation service, the
activation recheck and the clock lab were removed on 2026-12-02
([ADR-0013](adr/0013-remove-knowledge-context.md)). An older build installed
their units (the broker and the observation service masked, the recheck's
timer enabled), wrappers, two accounts and two groups, the broker's
commissioning directory and two socket directories. This build does not
manage any of it, so it refuses such a host the same way as Deception Lite
residue, with the same check: `packaging/install.sh` refuses to install
(with the running systemd's answer as well), and the activation pass reports
the node unhealthy (`retired_knowledge_context`) and grants nothing. List the
findings with `sudo python3 -IS tools/retired_residue_live.py --live /`. A
location that cannot be examined counts as a finding.

The broker's and the observation service's ledgers,
`/var/lib/azazel/state/knowledge-context` and
`/var/lib/azazel/state/mio-contextobs`, are audit evidence. They are not
residue: this build never reads or removes them, and they never block. Keep
them, or move them aside with the rest as below; do not delete them.

Nothing is removed automatically. Retire it by hand, as root, in this order:

1. Stop and disable the timer, and keep the units masked while you work:

   ```
   systemctl disable --now azazel-activation-recheck.timer
   systemctl stop azazel-activation-recheck.service azazel-knowledge-contextd.service \
       azazel-mio-contextobsd.service
   systemctl mask azazel-activation-recheck.service azazel-activation-recheck.timer \
       azazel-knowledge-contextd.service azazel-mio-contextobsd.service
   ```

2. Move the state aside instead of deleting it (the ledgers are audit
   evidence): `mkdir -m 0700 /var/lib/azazel/retired-knowledge-context` and move
   `/var/lib/azazel/state/knowledge-context`,
   `/var/lib/azazel/state/mio-contextobs` and
   `/etc/azazel/knowledge-context` into it. Delete the socket directories
   `/var/lib/azazel/run/knowledge-context` and
   `/var/lib/azazel/run/mio-contextobs`.
3. Delete the unit files `azazel-knowledge-contextd.service`,
   `azazel-mio-contextobsd.service`, `azazel-activation-recheck.service` and
   `azazel-activation-recheck.timer` from `/usr/lib/systemd/system/`, with any
   mask link or drop-in under `/etc/systemd/system/` and
   `/run/systemd/system/`; then `systemctl daemon-reload`. Delete the wrappers
   `az-knowledge-contextd`, `az-mio-contextobsd` and `az-activation-recheck`
   under `/usr/libexec/azazel/`.
4. Remove the accounts and groups: `userdel azknowledgeegress`,
   `userdel azmioctx`, then `groupdel azknowledge-context-client` and
   `groupdel azmio-contextobs` (and a remaining `azknowledgeegress` or
   `azmioctx` group). Files they still own are the ones moved in step 2.
5. Reboot. That clears any grant marker under `/run/azazel-activation/granted/`.
6. Run the detection above, with `--live`, again. It must print nothing. Then
   run `packaging/install.sh`, which runs the same check before it writes.

### Retiring a pre-first-light remote inference install

The remote inference transport and the remote M.I.O. opt-in were removed on
2026-12-02 ([ADR-0014](adr/0014-remove-remote-inference.md)). An older build
installed the masked unit `azazel-mio-remoted.service`, its wrapper
`az-mio-remoted`, the `azremote` account and group, the transport's directory
`/var/lib/azazel/remote` (the commissioned Provider Registry, if one was ever
placed there) and its socket directory `/var/lib/azazel/run/remote`. This
build does not manage any of it, so it refuses such a host with the same
check as the other retired components: `packaging/install.sh` refuses to
install (with the running systemd's answer as well), and the activation pass
reports the node unhealthy (`retired_remote_inference`) and grants nothing.
List the findings with `sudo python3 -IS tools/retired_residue_live.py --live /`.

The remote opt-in records are audit evidence, not residue: the route
ledger's `mio.remote.opt_in*` rows under `/var/lib/azazel/state/mio/route`
and the consent store `/var/lib/azazel/state/mio/remote-consent`. This build
never reads, changes or removes them, and they never block. Leave them where
they are; do not delete them. If the older build stopped between committing a
withdrawal to the store and recording it, the route ledger has no
`mio.remote.opt_in.withdrawn` row for it and this build does not add one; the
store's `opt-in.json` holds that withdrawal and is its record
([ADR-0014](adr/0014-remove-remote-inference.md#older-records)).

Nothing is removed automatically. Retire it by hand, as root, in this order:

1. Keep the unit masked while you work (it never ran in a released build,
   since nothing wired it): `systemctl stop azazel-mio-remoted.service` and
   `systemctl mask azazel-mio-remoted.service`.
2. Move the transport's directory aside instead of deleting it:
   `mkdir -m 0700 /var/lib/azazel/retired-remote-inference` and move
   `/var/lib/azazel/remote` into it. Delete the socket directory
   `/var/lib/azazel/run/remote`.
3. Delete the unit file `azazel-mio-remoted.service` from
   `/usr/lib/systemd/system/`, with any mask link or drop-in under
   `/etc/systemd/system/` and `/run/systemd/system/`; then
   `systemctl daemon-reload`. Delete the wrapper
   `/usr/libexec/azazel/az-mio-remoted`.
4. Remove the account and its group: `userdel azremote`, then a remaining
   `groupdel azremote`. Files it still owns are the ones moved in step 2.
5. Reboot. That clears any grant marker under `/run/azazel-activation/granted/`.
6. Run the detection above, with `--live`, again. It must print nothing. Then
   run `packaging/install.sh`, which runs the same check before it writes.

### Retiring a pre-first-light local model path install

Model fetching, offline model import, local model admission and the model
host were removed on 2026-12-03
([ADR-0016](adr/0016-remove-local-model-path.md)). An older build installed
the masked units `azazel-model-fetchd.service` and
`azazel-mio-locald.service`, their wrappers `az-model-fetchd` and
`az-mio-locald`, the root pre-start `az-mio-identity`, and possibly the
pinned `llama-server` under `/usr/libexec/azazel/`; the `azfetch` and `azmio`
accounts and groups; the fetcher's commissioning bundle
`/var/lib/azazel/fetch/commission` and hand-off directory
`/var/lib/azazel/fetch/ready`; the model store `/var/lib/azazel/models`; the
admission store `/etc/azazel/model-admission`; and the socket directories
`/var/lib/azazel/run/fetch` and `/var/lib/azazel/run/mio`. This build does not
manage any of it, so it refuses such a host with the same check as the other
retired components: `packaging/install.sh` refuses to install (with the
running systemd's answer as well), and the activation pass reports the node
unhealthy (`retired_model_path`) and grants nothing. List the findings with
`sudo python3 -IS tools/retired_residue_live.py --live /`.

Three things are evidence, not residue: locald's ledger `/var/lib/azazel/mio`,
the fetcher's refusal records under `/var/lib/azazel/fetch/partial`, and the
explainer's generation results and journal under
`/var/lib/azazel/incident-explain`. This build never reads, changes or
removes them, and they never block. Leave them where they are; do not delete
them.

Nothing is removed automatically. Retire it by hand, as root, in this order:

1. Keep both units masked while you work (neither ran in a released build,
   since nothing wired them): `systemctl stop azazel-model-fetchd.service
   azazel-mio-locald.service` and `systemctl mask` the same two.
2. Move what may hold commissioned or approved material aside instead of
   deleting it: `mkdir -m 0700 /var/lib/azazel/retired-model-path` and move
   `/var/lib/azazel/fetch/commission`, `/var/lib/azazel/fetch/ready`,
   `/var/lib/azazel/models` and `/etc/azazel/model-admission` into it. Delete
   the socket directories `/var/lib/azazel/run/fetch` and
   `/var/lib/azazel/run/mio`.
3. Delete the unit files `azazel-model-fetchd.service` and
   `azazel-mio-locald.service` from `/usr/lib/systemd/system/`, with any mask
   link or drop-in under `/etc/systemd/system/` and `/run/systemd/system/`;
   then `systemctl daemon-reload`. Delete the wrappers
   `/usr/libexec/azazel/az-model-fetchd`, `/usr/libexec/azazel/az-mio-locald`,
   `/usr/libexec/azazel/az-mio-identity` and, if present,
   `/usr/libexec/azazel/llama-server`.
4. Remove the accounts and their groups: `userdel azfetch`, `userdel azmio`,
   then a remaining `groupdel azfetch` or `groupdel azmio`. Files they still
   own are the evidence above and what was moved in step 2.
5. Reboot. That clears any grant marker under `/run/azazel-activation/granted/`
   and the old `/run/azazel-mio-identity`.
6. Run the detection above, with `--live`, again. It must print nothing. Then
   run `packaging/install.sh`, which runs the same check before it writes.

### Observe-baseline activation tooling (#206, P3)

`az-activation` prepares the inputs the observe-baseline activation pass
verifies at the next boot (see "Activating the integrated loop" above).
Nothing it does starts or enables a unit itself.

1. `sudo az-activation generation-publish` measures the installed unit files
   of the activation policy's scope (and the installed Edge package when
   edge-core is in scope), refuses any override or drop-in of those units
   other than a `/dev/null` mask, binds verified commissioning evidence, prints the
   generation digest and publishes after the digest is re-entered and
   `PUBLISH` typed. Publishing is not admission.
2. `az-activation request --operator LABEL --approval-id ID --seq N
   --valid-for SECONDS [--units …] --out FILE` writes the unsigned v2
   payload to `FILE` (create-only `0600`, in a directory not writable by group
   or others) and prints a summary with its `payload_sha256`. `--out` is
   required for the payload: the payload carries the commissioning evidence
   binding, so without `--out` only the summary is printed, nothing is
   written and it exits 1. It writes nothing else.
3. Sign it on the operator's workstation with `tools/operator_sign.py
   --purpose activation`.
4. `sudo az-activation install --payload FILE --signature FILE
   --confirm-sha256 HEX` verifies it against freshly collected context, the
   activation policy and the high-water floors, raises the floor and places
   `/etc/azazel/activation/approval.json` and `approval.sig`. Replacing an
   installed approval needs `--replace` and typing `REPLACE`. Once a floor
   exists, the approval's `--seq` must be above the floor's `approval_seq`;
   the only exception is installing the byte-identical installed pair again.
   So neither re-signing the same `--seq` to extend the expiry nor
   re-installing the same approval after its files were removed works any
   more: request a higher `--seq` and sign it anew. When the operator who
   signed the granted approval N is revoked, the next activation pass retires
   N: the floor becomes N+1 and is recorded (`activation.approval_retired`), so
   N stays refused after the operator is enrolled again, and the next
   installable `--seq` is N+2 (docs/activation-observe-baseline.md, section
   8.3).
5. **Raising the declared security epoch** (#251) ends every approval for
   the current epoch at once, the installed one included. It only raises
   and cannot be undone. `az-activation epoch-request --operator LABEL
   --to-epoch N --out FILE` writes the unsigned payload (node digest, digest
   of the current deployment declaration, current and new epoch); sign it on
   the workstation with `tools/operator_sign.py --purpose
   activation-epoch-raise`; `sudo az-activation epoch-raise --payload FILE
   --signature FILE` verifies it, asks for the payload SHA-256 again and
   `RAISE`, raises the high-water epoch floor, replaces
   `/etc/azazel/bootstrap/deployment.json` with the same declaration at the
   new epoch and records `activation.epoch_raised` in the activation ledger.
   `epoch-request` works without a high-water file (it only refuses a new
   epoch below an existing floor); `epoch-raise` refuses without one, so an
   approval must have been installed before. Afterwards request, sign and
   `install --replace` a new approval at the new epoch, with a `--seq` above
   the floor. Also:
   - a summary line `WARNING: the epoch rises by …` appears when the step is
     above 1000; check the number, it can never be lowered;
   - a signed payload that is not applied is deleted together with its
     signature (it has no expiry);
   - the bootstrap path binds the declaration as well. Do not raise while a
     bootstrap lease is valid (its revalidation is then refused until it
     expires). A bootstrap selection carries the declaration digest and is
     refused after a raise; it is never replaced, so root moves
     `/etc/azazel/bootstrap/selection.json` (and `selection.pending`) aside
     into a root-only directory, keeping it, while the controller is not
     running. A later bootstrap needs a new bootstrap approval and selection;
   - exit 2 with the ledger record missing (or the declaration's durability
     unconfirmed) cannot be repaired by running it again: record the raise
     outside the node as an audit gap.

   Details:
   [observe-baseline activation §11](activation-observe-baseline.md#11-raising-the-declared-security-epoch-251).

Exit 1 means nothing changed; exit 2 means a later step was not confirmed and
the state must be inspected before any retry. A missing high-water file on a
node whose activation ledger records a floor is never re-initialized from
zero; follow the
[recovery procedure](activation-observe-baseline.md#recovering-from-a-time-floor-set-too-far-ahead)
(`--recover-high-water`). Details:
[observe-baseline activation §3.1, §3.2](activation-observe-baseline.md#31-activation-approval-schema-v2-boot-free).
