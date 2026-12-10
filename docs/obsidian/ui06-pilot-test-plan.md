# UI-06 — pilot test plan (pre-registered)

Status: **pre-registered plan**, committed before any UI-06 measurement on
2026-12-09. Thresholds below are fixed here and are not changed after results
are seen; a result outside a threshold is reported as a failure. Results go to
[ui06-pilot-results.md](ui06-pilot-results.md).

## Scope and authority

The owner authorized (2026-12-09) placing the OBSIDIAN static files on the
pilot machine by the same method as the earlier preview: the systemd drop-in
`80-sustainment-preview.conf` bind-mounts `/opt/azazel-sustainment-preview`
over the installed `ui_static/`. Only `azazel-ui.service` is restarted. Wi-Fi,
SSH, gateway settings and the installed Nexus (pinned `a4f2249`) are not
changed. sudo is typed by the owner. The previous files are kept and restored
if the served files do not match.

This is a pilot-node presentation trial, not First Light evidence and not a
change to the pinned candidate.

## Under test

| | |
| --- | --- |
| Baseline | the preview "v2" currently served (index.html `971d488d…`, app.css `4b17cfd9…`, app.js `e47f1c6c…`, labels.json `c16d3ca4…`) |
| Candidate | OBSIDIAN at the head of the UI-05 branch (`feat/523-ui05-sustainment-view`) |
| Server | unchanged: the installed `az-ui` of `a4f2249` |
| Client | Chrome on the owner's Mac through the existing SSH tunnel to `127.0.0.1:8443`. **The browser does not run on the pilot machine**; browser CPU, RSS and power on the pilot machine are therefore not measured. |

## Measures and thresholds

| ID | Measure | Method | Threshold (pass) |
| --- | --- | --- | --- |
| A1 | Five screens render with this node's data | Chrome; each tab; count `.banner.bad` render errors | 0 render errors on every screen |
| A2 | No healthy word for unknown sources; fixture banner absent | page text | no `正常` on any card whose source is unknown/absent/stale |
| C1 | `/api/view` latency | 30 sequential `fetch("/api/view")` from the logged-in page (Mac Chrome, through the tunnel), baseline and candidate. The owner logs in; the agent never handles a login code or cookie. | candidate median ≤ baseline median × 1.2 + 20 ms |
| C2 | `az-ui` memory | `MemoryCurrent` of `azazel-ui.service` after 60 s of one page polling | candidate ≤ baseline + 10 MiB, and ≤ 50 % of `MemoryMax` |
| C3 | `az-ui` CPU | `CPUUsageNSec` delta over 120 s with one page polling | ≤ 2 % of one CPU on average |
| C4 | Static payload | bytes of the four files | reported (no threshold) |
| C5 | Host load with UI stopped vs one page polling | `/proc/stat` busy share and PSI `cpu some avg60`, 120 s each | reported (no threshold; the browser runs elsewhere) |
| D1 | UI restart does not touch other units | `systemctl is-active` of every `azazel-*` unit before and after restarting the UI | identical states |
| D2 | UI stopped: other units continue | stop `azazel-ui.service` and `.socket` for 60 s, compare states, start again | identical states; UI serves again afterwards |
| E1 | Headers | `curl -I` of `/`, `/static/app.js`, `/api/view` | CSP, `X-Content-Type-Options`, `Referrer-Policy`, `Cache-Control: no-store`, `X-Frame-Options: DENY` on all |
| E2 | Unauthenticated | `GET /api/view` without a cookie | 401 |
| E3 | Query string | `GET /?a=1` | 400 |
| E4 | Host check | `Host: evil.example` | 421 |
| E5 | Cross-origin POST | `POST /api/logout` with a foreign `Origin` | refused (4xx) |
| F1 | Short soak | one page polling for 10 minutes | `MemoryCurrent` growth ≤ 5 MiB; no `request_error` in the UI journal |

## Not run in this trial (recorded as NOT RUN)

Operator task evaluation against the old UI (B: accuracy, time, unsafe choices,
NASA-TLX); touch operation on the pilot machine's screen; browser CPU, RSS, power and
temperature on the pilot machine; battery operation; the fault cases that need a
changed node (external link loss, NOC observer stopped, Edge unreachable,
storage or memory pressure, malformed snapshots, suspend and resume); long
endurance runs. Each needs a separately approved procedure; VM or CI results
are not substituted.

## Stop conditions

Any other `azazel-*` unit changes state; the served files do not match the
candidate; the UI does not come back after a restart; the owner asks to stop.
On a stop, the baseline files are restored and the UI restarted.
