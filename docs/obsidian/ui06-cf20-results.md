# UI-06 — CF-20 results (2026-12-09)

Plan and thresholds: [ui06-cf20-test-plan.md](ui06-cf20-test-plan.md),
registered at commit `406e86f` (13:18 JST) before any measurement. No
threshold was changed afterwards.

Pilot: CF-20, Nexus pinned `a4f2249`, Debian 13, kernel 6.12. Client: Chrome
on the owner's Mac through an SSH tunnel; the owner typed every sudo password
and login code. Single runs on an idle node on AC power; not repeated, no
uncertainty estimate.

| | Files (sha256, first 8) |
| --- | --- |
| Baseline (preview v2) | index.html `971d488d`, app.css `4b17cfd9`, app.js `e47f1c6c`, labels.json `c16d3ca4` |
| Candidate (OBSIDIAN, UI-05 head) | index.html `4abf3260`, app.css `6e23d58b`, app.js `fe48ef5e`, labels.json `f14a8b78` |

Deployment: `deploy-ui-obsidian.sh` at 13:29 JST, `RESULT: OK` (served
files equal the candidate; v2 kept at `/opt/azazel-sustainment-preview.v2-20261209132931`; the script's
step-2 heading says "install v2" by a wording slip in the copied script, the
hash check after it is what establishes the installed version).

## Results

| ID | Measure | Baseline | Candidate | Threshold | Verdict |
| --- | --- | --- | --- | --- | --- |
| A1 | Render errors on the five screens with this node's data | — | 0 on each | 0 | **pass** |
| A2 | `正常` badge on a card whose tone is unknown, bad or warn | — | 0 found | 0 | **pass** (a page-structure check, not a semantic audit of every word) |
| C1 | `/api/view` latency, 30 fetches through the tunnel | median 152.4 ms, p90 166.2 ms | median 152.0 ms, p90 161.0 ms | ≤ 202.9 ms | **pass** |
| C2 | `az-ui` `MemoryCurrent` after 120 s polling | 37.3 MiB | 34.5 MiB | ≤ 47.3 MiB and ≤ 96 MiB | **pass** |
| C3 | `az-ui` CPU over 120 s polling | 0.62 % of one CPU | 0.69 % | ≤ 2 % | **pass** |
| C4 | Static payload (bytes) | 185 056 | 222 937 | reported | +20 % |
| C5 | Host busy, all CPUs, 120 s, one page polling | 1.12 % (PSI cpu some avg60 0.00) | 1.25 % (0.00) | reported | UI-stopped comparison: **NOT RUN** (D2 not run) |
| D1 | Other `azazel-*` units across the UI restart | — | unchanged (8 units; the timer-driven `azazel-units-observe` was mid-run at the first read and matched 8 s later) | identical | **pass** |
| D2 | UI stopped 120 s, other units continue | — | — | identical | **NOT RUN** (script staged; the owner's sudo was not entered during this session) |
| E1 | Headers on `/`, `/static/app.js`, `/api/view` | — | CSP, nosniff, no-referrer, no-store, DENY on all | all present | **pass** |
| E2 | Unauthenticated `/api/view` | — | 401 | 401 | **pass** |
| E3 | Query string | — | 400 | 400 | **pass** |
| E4 | Foreign `Host` | — | 421 | 421 | **pass** |
| E5 | Foreign `Origin` POST | — | 403 | 4xx | **pass** |
| F1 | 10 min soak, one page polling | — | memory 34.5 → 35.8 MiB (+1.3 MiB); CPU 0.71 %; 0 `request_error` | ≤ +5 MiB; 0 errors | **pass** |

Observed on the real node (information, not a test): the integrated screen
showed the communication path observed, events unknown (the Edge intake is not
running on this node), observe-only, and the next setup step; SUSTAINMENT
showed 1 of 18 units active, capability CORE, HG-05 unmeasured, 11 setup steps
pending; NOC showed one IPv4 and one IPv6 default route and the egress
throughput. No interface name or address was shown.

## NOT RUN

As registered: operator task evaluation against the old UI (accuracy, time,
unsafe choices, NASA-TLX); touch on the CF-20 screen; browser CPU, RSS, power
and temperature on the CF-20 (the browser ran on the Mac); battery operation;
fault cases that change the node (link loss, observer stopped, Edge
unreachable, storage or memory pressure, malformed snapshots, suspend and
resume); long endurance. Also D2 and the UI-stopped half of C5, above.

## Conclusion

On this pilot, OBSIDIAN served by the unchanged server met every registered
threshold that was run: no render errors, latency, memory and CPU equal to
the preview within noise, a clean 10-minute soak, and the server's security
responses unchanged. It does not show operator benefit, touch usability,
on-device browser cost, or behaviour under node faults; those remain open.
The pilot keeps OBSIDIAN in place; the v2 backup restores it if needed.
