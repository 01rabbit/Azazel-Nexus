# Read-only operator UI (`az-ui`)

Status: **implemented (first stage, read-only); checked in a browser and under
systemd in containers only, not on a VM or hardware.** In-process and
real-process tests cover the server, the browser boundary and the unit files
(`tests/unit/test_ui_serve.py`, `tests/unit/test_ui_model_and_login.py`).
Headless Chromium 156 in a container without a network (aarch64, and one
state on x86_64 under Rosetta) logged in with a real code and rendered the
five screens in the normal, degraded (absent, broken, stale, future-dated,
symlinked, oversized snapshot), recovered, 360 px and XSS-fixture states;
a container whose PID 1 is systemd ran the unit by socket activation as
`azui` and showed unreadable sections as permission denied, and stopping the
UI stopped nothing else. The record, its screenshots and what it does **not**
show (no VM, no hardware, no hands-on Chrome session on a Mac) are in
[ui-browser-2026-10-29.md](evidence/ui-browser-2026-10-29.md).

Since [ADR-0007](adr/0007-ui-read-leaves.md) (S-03, S-04) the UI reads the
operator snapshots from **byte-identical copies** their writers put in
`azui`-group leaves, so on a node it shows them instead of **権限なし**, and
its first screen answers four questions (below). The record of that change,
with the installer's own uids, gids and modes, is
[ui-read-2026-10-30.md](evidence/ui-read-2026-10-30.md).

The page follows the DOMINION design ([ADR-0019](adr/0019-dominion-operator-console.md),
[design](dominion/design.md)): SOC and NOC coequal. Since 2026-12-12 it has six
screens and no read-only badge ([below](#aligned-with-the-field-consoles-display-2026-12-12)).

## Aligned with the field console's display (2026-12-12)

The owner decided on 2026-12-12 to bring this page to the display of the field
console prototype (branch `proto/field-console-netroles`, port 8450), display
first; operations follow only after their own ADR (ADR-0028). What changed on
this page, all from the same `ui-model/1` document and with no new request:

- The rail has six screens in this order: ダッシュボード (`integrated`, the
  first screen), SOC セキュリティ, NOC ネットワーク, 連携ループ (`loop`), 持続,
  復旧. The address follows the screen (`#loop` and so on), so a reload stays on
  it. Touch rows are 60 px so the six fit the pilot's 563 px high screen.
  A seventh, M.I.O. 設定 (`mio`), follows 復旧 since ADR-0028 D6 c was
  unblocked by ADR-0030: its own screen, as on the field console
  ([below](#mio-settings-d6-c-d7)).
- The `READ-ONLY 読取専用` badge is gone. The sidebar note now says only that
  Edge alone decides and blocks and that Nexus observes, explains and advises.
  The notes beside commands ("shown only; this page runs nothing") stay, since
  they are still true.
- ダッシュボード: the verdict, then an urgent next step right under it (a
  routine one, continue setup or keep watching, comes after the details), the
  four areas, and the linked-loop picture (Edge → Nexus → Knowledge Lite →
  M.I.O. → operator → Edge, with the audit band), each part drawn from the
  units snapshot and the sections. The next step stays one press away.
- 連携ループ: the same parts as a chain (upstream, Edge gateway, intake,
  explainer, Knowledge Lite, M.I.O., Edge's decision, audit), the recent
  incidents with Edge's decision as not executed, the node's own state and the
  unit map.
- Wording is Japanese in the field view (`NOT MEASURED` is 未測定, machine codes
  show only in 詳細); normal is drawn quietly, warn, bad and unknown loudly.
- 持続 starts with one word on whether the operation can go on, then resource
  rings (same thresholds), the unit map (idle helper units are shown as waiting
  and not counted), usable capabilities and the seven separate axes.
- 復旧 starts with what is broken, worst first, then the setup steps as one
  plain Japanese list; each step's detail and command, the provider notice and
  the unit map are in 詳細.

Left out because the read model does not carry them (each needs a read-model
addition through an ADR): the newest M.I.O. advice record and its route,
Edge's upstream redirect and cooldown records, the Wi-Fi access point card and
the per-service memory table. Left out by rule: every operation (network
assignment, re-commissioning, service restart, M.I.O. settings and trial,
per-user bandwidth, showing the Wi-Fi passphrase) and everything of Deception
(AGENTS.md, ADR-0012). Nothing here has been checked on the target hardware or
with operators.

The UI is a local web page that shows what `azazel-nexus status --json`
(schema `azazel-nexus/status-view/4`) and `azazel-nexus setup --json` show,
on seven screens. Since [ADR-0028](adr/0028-operator-console-operations.md) it
has buttons for three operations only: restarting a unit from a fixed list,
showing the access point's joining details, and the record of those
operations. The server passes each to the operations service `az-opsd`
([below](#operations-adr-0028)); the page itself performs nothing. It has no
button that confirms, approves or stops anything. Edge decides and enforces security;
Nexus observes, explains and advises. Edge's decisions reach this node only as
`would` (observe-only, not executed), and the page says so on every incident.

## Defaults adopted for the first stage

Each of these is a default the owner can change later (see
[the assessment's open questions](#open-questions-for-the-owner)).

| Topic | Default |
| --- | --- |
| Technology | Python standard library (`http.server`, `socketserver`) and six static files shipped in the runtime package (`ui_static/`: the page, style, script, labels, and the brand mark and logo images). No CDN, web font, external request or new dependency. Same code on Arm and amd64. |
| Listening | systemd socket activation: `azazel-ui.socket` has `ListenStream=127.0.0.1:8443` and passes the socket (fd 3) to `azazel-ui.service`, which only accepts on it. |
| Transport | Loopback HTTP, no TLS. The session cookie therefore cannot carry `Secure`. |
| Activation | Not governed by the activation controller (no grant marker, never masked or unmasked by a pass, in no lease). The preset says `disable`; an operator enables the socket explicitly. No unit requires, binds to or wants the UI. |
| Account | `azui`, no shell, no home, **no supplementary group** (not `azazel-operator`, no daemon socket group). No new read group: `azui` is the setgid group of the UI read leaves (`run/ui-read/<leaf>`, `2750 <writer>:azui`, [ADR-0007](adr/0007-ui-read-leaves.md)), which it reads and never writes. |
| Login | `azazel-nexus ui-login` (read-only, operator group) prints a one-use code valid for 60 seconds, starting the UI first if it is not running ([below](#when-the-ui-is-not-running-yet)). On the node's own desktop the console launcher reads the same code and opens the page logged in ([below](#opening-the-console-logged-in-adr-0028-d7)). |
| Screens | ダッシュボード (`integrated`, the four answers), SOC, NOC, 連携ループ (`loop`), 持続 and 復旧 ([ADR-0019](adr/0019-dominion-operator-console.md); order and names since 2026-12-12, [below](#aligned-with-the-field-consoles-display-2026-12-12)). |

## How it runs

```
azazel-ui.socket (systemd, IPv4 loopback only, IPAddressAllow=localhost)
        |  fd 3 (LISTEN_FDS=1)
        v
azazel-ui.service -> /usr/libexec/azazel/az-ui  (azui; AF_UNIX only; PrivateNetwork=yes)
        |  in process, read only
        +-- azazel-nexus --snapshot-reader ui status --json
        |       (the status read model, its snapshots from run/ui-read/<leaf>)
        +-- azazel-nexus setup --json    (the setup guide)
        +-- stat() of the files status reads (permission or absence)
        +-- lstat() of the observer timers' wants links (enabled or not)
        |
        +-- writes only /var/lib/azazel/run/ui-login/login-code.json (2750 azui:azazel-operator)
```

* **It never creates a socket of an internet family.** `az-ui` adopts the
  descriptor systemd passes (`socket.socket(fileno=3)`; the family comes from
  the descriptor) and refuses to start unless it is one listening IPv4 stream
  socket bound to `127.0.0.1`. It subclasses `socketserver.BaseServer`, not
  `TCPServer`, so no standard-library server builds a socket for it. The
  runtime boundary test pins this: `ui_serve.py` is the one module that may
  construct a socket from a descriptor without naming a family, and it may
  name no `AF_INET`, `bind`, `listen`, `connect` or server class
  (`tests/unit/test_runtime_boundary.py`, `ADOPTED_LISTENER`). The listener
  exemption (`LISTENER_EXEMPT`) was **not** widened.
* **The unit** (`packaging/systemd/azazel-ui.service`, generated from
  `hardening.UI_PROFILES`) is `RestrictAddressFamilies=AF_UNIX`,
  `PrivateNetwork=yes`, `IPAddressDeny=any`, the shared sandbox, no
  capability, `ProtectProc=invisible`, bounded memory and tasks, and writes
  only the login-code leaf. A socket-activated service's own IP lists cover
  only sockets it creates; the accepted connections are covered by the
  socket unit's `IPAddressDeny=any` / `IPAddressAllow=localhost`.
* **Stopping the UI stops nothing else.** No unit names `azazel-ui.*` in
  `Requires=`, `BindsTo=`, `Wants=`, `PartOf=` or any ordering, and no daemon
  reads anything the UI writes (test:
  `test_nothing_depends_on_the_ui_so_stopping_it_stops_nothing`).

### What the UI account can read

`azui` is in no group but its own. The operator snapshots are
`2750 <daemon>:azazel-operator`, which `azui` cannot open; since
[ADR-0007](adr/0007-ui-read-leaves.md) each of their writers also puts a
byte-identical copy into its own `run/ui-read/<leaf>` (`2750 <writer>:azui`),
and `az-ui` runs `status` with `--snapshot-reader ui`, which reads those
copies with the same strict readers and the same freshness:

| Copy | Writer | UI leaf |
| --- | --- | --- |
| `audit-status/v1` | `az-auditd` | `run/ui-read/audit` |
| `edge-intake-status/v1` | `az-edge-intaked` | `run/ui-read/edge-intake` |
| `incident-explain-status/v1`, recent incidents | `az-incident-explaind` | `run/ui-read/incident-explain` |
| `knowledge-status/v2` (v1 still read) | `az-knowledge-lited` | `run/ui-read/knowledge` |
| `mio-status/v2` | `az-mio-entryd` | `run/ui-read/mio` |
| `units-status/v3` (old `v1` and `v2` still read) | `az-units-observe` | `run/ui-read/units` |
| `noc-status/v1` | `az-noc-observe` | `run/ui-read/noc` |
| `mio-advice-status/v2` (M.I.O. advice, [ADR-0030](adr/0030-linked-loop-fabric-protocol-mio-advice.md) D9) | `az-mio-advised` | `run/ui-read/mio-advice` |

The incident card also shows M.I.O. advice for that incident in its own
block, 「◇ M.I.O. 助言（助言のみ・判断は Edge と運用者）」
([ADR-0030](adr/0030-linked-loop-fabric-protocol-mio-advice.md) D9): the
label 「AI 助言（M.I.O. 経由・端末内モデル・未検証）」 when a pinned model
answered (with its name and shortened digest) or 「決定論の案内（M.I.O.・モデルなし）」
with the reason no model was used; the hypotheses, the missing evidence, the
recommended checks and the Knowledge Lite techniques M.I.O. was given; and
every port or address the advice wrote that its input does not carry, as
「入力に無い値」. M.I.O.'s sentences are display text, never instructions.
Without the advice unit (off unless the signed lease names it) the block says
the record cannot be read.

The recent incident card renders a complete slow M.I.O. result in its own
block, labelled `model_proposed_unverified` and advisory only. It never merges
that text into observed facts, Edge's decision, or the fast M.I.O. assessment.
Queued and terminal states carry status only; an expired recent snapshot does
not display slow-result text.

What has no copy -- the Edge probe result (it carries the package digest and
free-text reasons), the Knowledge Lite store, the route ledger, the model
store, the Core reserve record, the remote consent -- is still read directly
and shown as **権限なし (`permission_denied`)** with the reason
`access_permission_denied`, never as absent and never as healthy: the server
`stat()`s each path and sends what it found (`access`). A copy that is not
there yet (a node upgraded without re-running `install.sh`, or a writer that
has not run) is **absent**; one whose observer timer is not enabled is
**観測なし（未有効化）**.

## Browser boundary

| Rule | How |
| --- | --- |
| Login | `azazel-nexus ui-login` prints a one-use code (10 symbols, about 49 bits) that the UI wrote to `/var/lib/azazel/run/ui-login/login-code.json`, readable only by `azazel-operator`. Each code is redeemable once, for 60 seconds from issue; a new code appears every 30 seconds and at once after a login. At most 10 wrong codes are evaluated per 30-second window, from anyone; past that, every login attempt in the window is refused **unevaluated** (`429 login_throttled`), the correct code included, and no code is withdrawn. Guessing is thus bounded at 20 tries a minute against a 49-bit code that lives 60 seconds. The code reaches the server only in a POST body: typed into the form, or carried by the console launcher in the URL fragment (`#login=<code>`), which a browser never sends and the page removes before its first request. |
| Session | Cookie `azui_session`: `HttpOnly; SameSite=Strict; Path=/; Max-Age=3600`, no `Secure` (loopback HTTP). Held in memory only; idle 10 minutes, at most 60 minutes, at most 8 sessions; a restart ends all. A clock step backwards ends a session. |
| Host | `Host` must be exactly `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding); anything else is `421`. |
| CSRF | A POST (login, logout) needs `Origin` equal to `http://<Host>`, `Content-Type: application/json`, a body of at most 1024 bytes, no `Sec-Fetch-Site` other than `same-origin`, and a token: the session's synchroniser token for logout, a signed double-submit token (`azui_login` cookie, 5 minutes) for login. |
| GET | Changes no state on the server. |
| Slow or broken clients | Each read has a 5-second timeout and each connection a 10-second total deadline from accept, after which the server shuts the socket down and frees the slot (at most 16 at once). A `Content-Length` that is not ASCII digits is `411`; a body that is shorter than declared or stops arriving is `400 body_unreadable`. A handler failure is journalled as the one word `request_error`, never a traceback or a client address. |
| URL | No query string or fragment is accepted anywhere (`400`), so no token can travel in a request line. The launcher's `#login=<code>` is a fragment, which stays in the browser. |
| Headers | Every response, refusals included: `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy` and `-Resource-Policy: same-origin`, a `Permissions-Policy` that disables device features. |
| Static files | Seven request paths mapped to six files read once at start; a request path is never joined to a filesystem path. |
| XSS | The page writes with `textContent` only. `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` and the `Function` constructor are absent (tested by scanning `app.js`). JSON is escaped (`<`, `>`, `&`, U+2028, U+2029). An AI summary or a Knowledge name is shown as text and never linked. |
| Not sent | Keys, credentials, the login code (the server never sends it; only the operator's terminal or the launcher's private redirect page holds it), raw logs, journal lines, exception text, interface names or addresses. The document (`azazel-nexus/ui-model/1`, `azazel_nexus.ui_model`) is an allowlist over the status read model, which is itself an allowlist; the interface list is not copied at all. |

### What another account on the same host can do

Loopback is shared by every account on the host, so the boundary above is
against reading, not against interference:

* **Login interference.** Any local account can send wrong codes and so keep
  the login throttled (`login_throttled`) for as long as it keeps sending.
  It cannot learn or invalidate the operator's code, and sessions already
  open are unaffected. The page tells the operator that another account on
  the host may be sending codes; `journalctl -u azazel-ui.service` shows
  `az-ui: login_throttled`, and stopping the UI ends it. A local account can
  likewise hold the 16 connection slots, each for at most 10 seconds at a
  time. Neither touches anything but the UI.
* **Cookies are not isolated by port.** A browser sends `127.0.0.1` cookies
  to every port on `127.0.0.1`, and a page served from another port on this
  host is same-site for `SameSite=Strict`. A local account that serves a page
  on another port can therefore overwrite or delete the UI's cookies in the
  operator's browser (log the operator out, or plant a login token so the
  next login attempt fails). It cannot read the `HttpOnly` session cookie
  through the page, and the `Origin` check refuses its POSTs, so the limit
  is login interference, not access.
* **Check the listener before typing a code.** 8443 is not a privileged
  port: if the UI's socket is not active, another local account could listen
  there and show a look-alike login page to collect a code. Before typing a
  code, check `systemctl is-active azazel-ui.socket` (it must say `active`).
  A collected code is one use and expires in 60 seconds, and the page it
  would open shows only what `status --json` shows.

## Screens and vocabulary

The Japanese labels are one table, `runtime/src/azazel_nexus_runtime/ui_static/labels.json`.
Every word is shown with its English enum value beside it in small type, so a
reader can match it against the documents
([integration-display.md](integration-display.md),
[noc-observation.md](noc-observation.md)). Each state is shown by colour,
word and mark together (● 正常, ▲ 注意, ■ 異常, ？ 不明, ◆ 情報), never by
colour alone. Unknown, unmeasured, stale, not collected and permission
denied are never green and never "正常"; only `attested`, `available`,
`current`, `done`, `fresh`, `running`, `verified-ready` and `ok` are (tested).
What a section says it read -- `observed` (NOC), `read` (services),
`recorded` (M.I.O.), `measured` (storage) -- is shown as information, not as
health. So are the M.I.O. card's unchanged period (`age_s`) and its writer's
liveness (`evidenced`, `counted`: information; `not_evidenced`,
`not_counted`: unknown). Inside a section, every value under `status`, `state`, `freshness`
or `collection` goes through the label table and every `reason_code`,
`reason` and `conditions` entry through the reason table (`app.js`
`WORD_KEYS`/`REASON_KEYS`, kept equal to the tests).
Each card shows when it was observed and how long ago.
Field names in a card's table are shown in Japanese with the field name
beside them (`labels.json` `keys`); fixed English sentences (the M.I.O.
notice, the setup notice, the handoff notice, what Knowledge Lite's
"functional" means and does not mean, the external modules' reasons) are
shown in Japanese with the original in small type (`texts`); any other
English sentence is shown as the original, labelled so. A field name or a
fixed sentence without a label fails the tests. Storage and the units list
are tables, one row per location or unit, sizes in readable units.

Knowledge Lite and the M.I.O. route are each shown twice: as read directly
by `azui`, and as the owning daemon's snapshot. Each card says which path it
is; a direct read `azui` may not make says so and points at the snapshot;
and when the two disagree, both cards say they disagree rather than leaving
one of them to look wrong.

| Screen | Shows | Source |
| --- | --- | --- |
| INTEGRATED 統合状況 (`integrated`) | The four answers first. **Is communication being kept?** What the passive NOC observation saw of the default route and its link (IPv4, IPv6), the Edge unit's state, and that reachability is not measured: the best word is `path_observed` (information), never "正常". **What is happening?** The number of open incidents as the intake (which owns the incident ledger) reports it, the explainer's list beside it (at most twenty rows; a disagreement, a broken chain, a storage failure or a lag is said), the most severe (a smaller number is more severe) and how many carry an AI explanation (inference, shown apart); "none open" only when the intake is fresh, running and reports zero and the list shows none open. **What is handled automatically?** Edge's decisions as *would, not executed*, by action, and the execution result `none` (Nexus accepts observe-only decisions only). **What does the person on duty do next?** An ordered list: check the uplink, review the incidents and hand off to an expert, check failed units, enable the observers (the command), check unreadable or stale sources, continue setup, or keep monitoring. Each answer separates observed facts, AI inference, Edge's decision and the execution result, and says unknown, stale, absent, not enabled or permission denied as such. Below them: a constraint strip (execution mode, capability state, audit, and reachability, mission-service health as NOT MEASURED, and how many resource groups were read), the SOC and NOC digests side by side at equal width, the situation map, the uplink throughput strip, storage, the unit map, the setup track and the next steps (each step's screen as a button, each command as text). | `summary`, `capability`, `health`, `noc`, `edge_core`, `services`, `storage`, `knowledge_lite`, `mio`, `setup` |
| SOC セキュリティ運用 (`soc`) | The SOC digest (the intake's total and the retained list's count apart; a list that cannot be used counts nothing), then the incident table (sort, filter, selection kept across refresh; the card list one press away) and the selected incident. Per incident, in separate blocks: observed facts; Edge's decision as *would, not executed*; the actual execution result, fixed as "none (Nexus accepts observe-only decisions only)"; the advice and its kind (AI, deterministic reference, deterministic notice); M.I.O. advice from the advice unit (ADR-0030 D9, its label, route, hypotheses, gaps, checks, Knowledge techniques and unverified values; advice only); the citations, each with its bundle (shortened digest), generation, freshness, lookup time and source (`citation_state` `shown` / `none` / `withheld`; a row written before #362 says those were not recorded) and the count of citations recorded but not shown. Edge's own forwarding counts and Nexus's own decoy observation are kept apart. Then the sources (intake, recent list, retained coverage, audit, Knowledge Lite, M.I.O.) and three detail views: Edge, the execution mode and the explainer; the M.I.O. route and its snapshot; Knowledge Lite and citations (Knowledge Lite state, freshness, generation, what "functional" does and does not mean, the verified bundle's facts (shortened digest, signing key ids, static and dated claim counts, nearest expiry; a withheld fact says so), the cryptographic implementation status, the operator snapshot of `knowledge.status`, the external peer (absent by design) and the citations of recent incidents.) | `edge_loop`, `edge_core`, `enforcement`, `mio`, `mio_status`, `mio_advice`, `knowledge_lite`, `knowledge_status`, `external_modules`, `health` |
| NOC ネットワーク運用 (`noc`) | The NOC digest, the uplink by family (default routes, egress ifindex, linkdown; reachability NOT MEASURED), the throughput strip, one table row per interface by ifindex (operstate, carrier, MTU, speed, rates, error and drop deltas, address counts, DHCP lease facts; the role is ROLE UNKNOWN unless commissioning evidence is given), DNS configuration and route counts. The passive observation as the read model carries it: its word (`observed`, or `unknown` with the collection's reason), freshness, each item's state and reason (an active check is `not_measured` / `active_check_not_performed`, never "down"), counts by ifindex. No interface name or address. Detail views: the observation and gateway-observation permission with the gateway units, and the whole passive observation as a tree. | `noc`, `observation`, `gateway_observation`, `services` |
| SUSTAINMENT 作戦持続 (`sustainment`) | Storage and the unit map; mission-service continuity as unknown (no independent service observation; appliance uptime is not mission continuity); resource telemetry as read when the view was built (power and battery, CPU, memory and I/O pressure, memory, CPU package temperature and throttle counts; ADR-0020), each group NOT MEASURED with its reason when it was not read, with no threshold, score or remaining time; the capability state (not an authority level) with HG-05, retained and lost capabilities. Detail view: storage per location, services per unit and the M.I.O. ceiling and provider (operator view). | `storage`, `resources`, `services`, `capability`, `setup.hg05`, `operator_view` |
| RECOVERY 復旧・証拠・引継ぎ (`recovery`) | The setup guide's steps and their next commands **as text** (the page runs nothing), provider admission, health, each unit's state and each storage location, the explainer's chain recovery hint and status's next actions. The unit map stays here for failed-unit diagnosis, and the handoff procedure points to SOC, where each incident's package is fetched and checked. Detail view: Fabric and what continues regardless. | `setup --json`, `health`, `services`, `next_actions`, `enforcement`, `fabric`, `integration` |

### Reading the explainer right after a restart

Shortly after `azazel-incident-explaind` restarts with a checkpoint, the
explainer may be shown as behind (`explainer_behind`, with a count) and no new
explanation appears. That is the designed 60-second wait of the rolling
rate budget, not a fault. Recorded explanations are not changed by the
restart (they live in the explanation ledger, which the window is only a
view of) and rows keep updating from new transitions. A handoff exported
from this page cannot read the explanation ledger and reports
`not_readable_by_principal` as before; see [operations](operations.md) for
what a sudo export shows meanwhile. An asynchronous model proposal, whether
still running or already completed before the restart, can change state: after
restore its `slow_analysis` becomes degraded (`unavailable_after_restart`).
If the restored window would exceed the 256 KiB bound, other rows may also be
reduced as described in [operations](operations.md) (Issue #427); the
explanation ledger is unchanged either way. If the behind state continues well
beyond a minute, treat it as a different cause: check that the explainer card's
observation time is still fresh and whether a storage failure is noted, then
read the last explanation time and refusal counts from status as described in
[operations](operations.md). The page shows neither of those, and does not
estimate the remaining time.

### When a refresh fails

The page refreshes `/api/view` every 5 seconds (a request that has not answered within 8 seconds counts as timed out). What stays on screen depends on why it failed:

| Response | Screen |
| --- | --- |
| 401 | Back to the login screen; panels, open/closed state and live text are discarded. |
| 403, 421 | The previous content is discarded and a refusal notice is shown; polling continues and a later 200 restores the screens. |
| Timeout, no connection, 5xx, 408, 429 | The previous content stays, under a prominent "更新停止" notice with the time the page last got a valid answer. That time is when this page fetched, not an observation time inside the data. |
| 404, 410, other 4xx | Same notice, worded as "not found" / "rejected"; it is not read as "no data" or "healthy", and a missing endpoint is not called deleted. |
| 200 with an invalid body | Not used; the previous content stays under the "応答の形式が不正" notice. |
| Failure before the first valid answer | "表示できる前回データはありません". |

The last-fetch time moves only on a valid 200. The notice names the cause with fixed wording; response bodies and exception text are never shown. While a reboot is expected (a re-commissioning reboot stage was pressed with the automatic reboot, or the run waits for a boot), a timeout or a lost connection is said as 再起動しています。起動したらログインし直してください。 instead of the 更新停止 cause, with the same note that the content below is the last one fetched.

Each refresh rebuilds the screens and then patches them into the page (owner, 2026-12-12): an element of the same kind with the same focus key and the same other attributes (ARIA state, a link) is kept, and only its text, its class, `hidden`, `disabled`, `checked`, `open` and value, and its handlers are brought up to date; anything else is replaced. The patch writes no attribute by name. A button whose data did not change, an open confirmation, a field being typed in (its value is not overwritten while it has the focus) and the focus itself stay the same elements across a refresh, so a press is not lost to a redraw; a read-only part still changes on the next refresh. Handlers are attached through one dispatcher that runs the newest handler with the live element. Tested in the stub DOM only (`ui_ops_harness.js`); not in a browser. A response that arrives after logout or a refusal is ignored. Server-side authentication, authorization and the allowlist are unchanged.

### The operator snapshot and NOC sections

`knowledge_status`, `mio_status`, `services` and `noc` are the snapshots the
owning daemons and observers write into operator-readable leaves (U2, U3,
[operations.md](operations.md)); `storage` and `resources` are measured when status runs.
The UI reads their copies in `run/ui-read` (ADR-0007); each card's source
says `leaf: ui`. `azui` does not join `azazel-operator`. A read model that lacks one of these
sections (an older one, or a fixture saved before them) lists it under
`pending` with `section_absent_from_read_model`, and the page says
**未取得**. Any other new section is not passed through until it is listed
in `ui_model.UI_SECTIONS`.

## Operations (ADR-0028)

Status: **implemented, not verified.** Unit tests only
(`tests/unit/test_opsd.py`, `tests/unit/test_opsd_netroles.py`,
`tests/unit/test_opsd_bandwidth.py`, `tests/unit/test_opsd_recommission.py`, and
`tests/unit/test_ui_ops_buttons.py` with `ui_ops_harness.js` for the page in a
stub DOM); nothing has run on a systemd host with polkit, with `CAP_NET_ADMIN`
as `azops`, on hardware, or with an operator.

### What the operator sees (D7)

Each operation is one press on the screen where its need is shown, plus at
most one confirmation; nothing is typed and no other screen opens. Every
answer is shown as the one sentence of its result code (labels.json `ops`,
equal to `ops_contract.RESULT_SENTENCES_JA`), beside the button.

| Operation | Where | Presses |
| --- | --- | --- |
| Restart a unit | 持続 (サービスの稼働状況, and the map on 連携ループ) beside a unit that is failed, or stopped and not idle by design; 復旧 beside a failed unit in the list of what to fix | **再起動**, then **再起動する** in the confirmation, which says the unit is stopped and started again, nothing else changes and nothing needs undoing (やめる closes it). The state and the record are read again afterwards. |
| Joining details | NOC, card Wi-Fi アクセスポイント | **接続用のパスワードを表示**: SSID, passphrase and a QR code drawn with DOM cells from `qr_rows` (no image, no `data:` URL), hidden again after 30 s, on leaving NOC or with **隠す**. No confirmation, since nothing on the node changes. See below for the rest of the card. |
| Network roles | NOC, card ネットワークの役割 | Picking a role is checked at once (no press); **確認** checks again. **反映**, then **反映する** in the confirmation. While unconfirmed, **確定** or **元に戻す**, one press each. See below. |
| Bandwidth limits | NOC, card 帯域の上限（端末と役割） | A device's role or name: pick or type, **変更**, then **変更する**. A registered device: **登録を外す**, then **登録を外す** in the confirmation. The roles' ceilings and the role of unregistered devices: pick, **上限を反映**, then **反映する**. **上限をすべて止める** / **上限を再開**, each with one confirmation. See below. |
| Re-commissioning | NOC, card 守りの組み直し, below the network roles, whenever its state was read | When the roles confirmed there need it: **組み直す**, then **始める**. Otherwise: **承認を更新**, then **更新を始める** (mode `renew`). Each later stage **進める：…**, then **進める**; **取りやめる** before the approval is replaced. Root steps by the helper of [ADR-0031](adr/0031-console-recommissioning-signing.md); see below. |
| M.I.O. settings | M.I.O. 設定 (`#mio`), its own screen | Choosing a route or the model order changes nothing yet; **今の設定に戻す** returns the form to what is in use. **反映**, then **反映する** in the confirmation, which names the setting before and after and how to go back. See below. |
| Operations record | 復旧, card 操作の記録（最近） | none: read when the screen opens and every 30 s while it is shown; the newest 10, each with time, the operation in Japanese and its result sentence. A request with no result among the rows says so. |

A restart button is drawn only for a unit in `ops_contract.RESTARTABLE_UNITS`
(copied to labels.json `ops.restartable`, a test compares) whose state was
read as failed, or as inactive when it is not a helper that is idle by design.
A masked unit (withheld by this boot's activation pass) gets none. The list
only decides where a button is drawn; `az-opsd` decides what is allowed.

The passphrase is kept only in the page's memory while the NOC screen is
shown. Leaving the screen, hiding the page, logging out, any refusal of the
view and two minutes on the screen drop it; an answer that arrives after the
operator left is dropped too. The page writes nothing to the console. In a
saved fixture every press shows 「これは保存した表示の実演なので、操作はできません。」
and nothing else happens.

### Routes

`az-ui` performs no operation itself. For a logged-in operator it passes a
request to `az-opsd` (account `azops`) over `/var/lib/azazel/run/ops/ops.sock`.
systemd creates that socket (`azazel-opsd.socket`) as `azops:azui 0660` in a
`root:azui 0710` directory: `azui` is the UI's own primary group, which no
other account joins, so the UI unit kept its pin (`_check_ui_unit`: still no
supplementary group, no capability, `AF_UNIX` only, `PrivateNetwork=yes`), and
`az-opsd` also refuses every peer whose `SO_PEERCRED` uid is not `azui`'s. The
connecting code is its own module (`ops_client.py`, `AF_UNIX` to the fixed
path); `ui_serve.py` still makes no socket.

| Route | Verb | Body |
| --- | --- | --- |
| `POST /api/ops/service-restart` | `service.restart` | `{"unit": "<one of ops_contract.RESTARTABLE_UNITS>"}` |
| `POST /api/ops/ap-details` | `ap.details` | `{}` |
| `GET /api/ops/records` | `records.recent` | none |
| `GET /api/ops/net-state` | `net.state` | none |
| `POST /api/ops/net-plan` | `net.plan` | `{"roles": {"<interface>": "external" \| "internal" \| "unused", ...}}` |
| `POST /api/ops/net-apply` | `net.apply` (fresh) | `{"roles": {...}, "plan": "<the digest net.plan returned>"}` |
| `POST /api/ops/net-confirm` | `net.confirm` (fresh) | `{}` |
| `POST /api/ops/net-rollback` | `net.rollback` | `{}` |
| `GET /api/ops/bw-state` | `bw.state` | none |
| `POST /api/ops/bw-set` | `bw.set` | one of `{"devices": {"<id>": {"name", "role"} \| null}}` (one device), `{"roles": {"<role>": {"down_kbit", "up_kbit"}}, "default_role"?: "<role>" \| null}`, `{"enabled": true \| false}` |
| `GET /api/ops/recommission-state` | `recommission.state` | none |
| `POST /api/ops/recommission-start` | `recommission.start` (fresh) | `{"mode": "full" \| "renew"}` |
| `POST /api/ops/recommission-next` | `recommission.next` (fresh) | `{"stage": "<the current stage>"}`, and for a signature stage also `"signature": "<128 hex>", "payload_sha256": "<the SHA-256 the card showed>"` |
| `POST /api/ops/recommission-payload` | `recommission.payload` | `{}` |
| `POST /api/ops/recommission-cancel` | `recommission.cancel` | `{}` |
| `GET /api/ops/mio-settings` | `mio.settings.state` | none |
| `POST /api/ops/mio-settings-set` | `mio.settings.set` | `{"route": "local" \| "none", "models": ["<pinned model>", ...]}` (`[]` for `none`) |

A POST needs the session and its CSRF token like logout. A verb flagged
fresh in `ops_contract.VERBS` (`net.apply`, `net.confirm`,
`recommission.start` and `recommission.next`) is refused with `login_again` when the
session's login is older than 900 s (D4), and nothing else is asked. Undoing
(`net.rollback`, `recommission.cancel`) is never behind a fresh login. A saved fixture performs no operation
(`demo_no_operations`). Each answer is `{"code", "message"}` with the code's
one Japanese sentence from `ops_contract.RESULT_SENTENCES_JA` (D7), plus a
`request_id` and, for `ap.details`, the SSID, passphrase, security and a QR
matrix (`qr_rows`, rows of `0`/`1`, which the page will draw with DOM
elements; the CSP allows no `data:` image). The service and its ledger are
described in [operations](operations.md#operator-console-operations-az-opsd-adr-0028).

Network roles (D6 a): `net-state` lists the physical devices (`interface`,
`label`, `kind`, carrier, bridge port, IPv4 addresses, whether it carries
the management path), the roles the node runs now as read back, the access
point's radio, `br0`'s address and a pending apply with its remaining
seconds. `net-plan` returns `plan` (a digest), the roles, `errors` and
`warnings` (each `{"code", "interface", "message"}`, the sentence from
`ops_contract.NET_NOTES_JA`), the `steps` and the `ruleset` that apply would
run, and `rollback_seconds` (180). Apply sends the roles and that digest
back; if the node changed in between it answers `net_plan_changed` and
changes nothing. After `net_applied` the page has 180 s to send
`net-confirm`; otherwise `az-opsd` undoes the change by itself.

`net-state` also carries `ap`, the access point as the NOC card shows it:
`state` (`read`, `ap_not_configured` or `ap_unreadable`), and when read the
radio's `kind` (`usb-wifi` / `builtin-wifi`), `ssid`, `security`,
`broadcasting` (the radio is in AP mode on a channel), `channel`, `band`,
`width_mhz`, `txpower_dbm` and `stations` (a count). They come from the
hostapd configuration and from nl80211 get requests and one station dump
(`wireless_mode.read_ap_radio`) with the netlink family `az-opsd` already
has; a station's address is in the kernel's dump and is never read. The
passphrase is not in `net-state`; it stays behind `ap-details`, which is
recorded. A value that could not be read is `null`.

### The Wi-Fi access point card on NOC

Status: **implemented, not verified** (stub DOM, `ui_ops_harness.js` mode
`net`, and in-process tests with a synthetic sysfs; the nl80211 reads have
not run on hardware). The shape follows the field console prototype (owner,
2026-12-12): one bold line, 電波を出しています or 止まっています (or that
the state could not be read), with the SSID and つながっている端末 N 台 beside
it; a short table of チャンネル (number, band and width), 暗号化, 送信出力
and 使っている機器; いまつながっている端末はありません。 when the radio is
up with nobody on it; the one button **接続用のパスワードを表示**; and one
note that device MAC addresses are not shown and that the password is shown
only on a press, for 30 s. The radio is named by its kind (USB の Wi-Fi
アダプター, 内蔵の Wi-Fi), never by its interface name, which can embed a
hardware address. Without a hostapd configuration the card says so in one
line and offers no button. The card does not list the devices on the access
point; the bandwidth card lists the protected LAN's devices by name and
address.

### Network roles on NOC (D6 a, D7)

Status: **implemented, not verified** (stub DOM only, `ui_ops_harness.js`
mode `net`). It is a card on NOC, not a seventh screen (owner decision
2026-12-12); the field console prototype had its own tab for it.

The card reads `net-state` when NOC opens; the page also reads it with the
first view and every 30 s on any screen (for the bar below).
Each physical device is one row: its Japanese label (本体 LAN, USB Wi-Fi …),
its kind, its interface name in small type, whether a cable is in, whether it
carries the management connection now, and a selector preset to the role the
node runs now. The access point's radio is shown fixed as 内部. A wireless
device that is not the access point offers only 外部（上流） and 使わない. No
hardware address is shown (`net-state` carries none). When Edge's gateway
filter table is loaded, the card shows `edge_gateway_rules` plainly at the
top: changing the uplink here may not make traffic flow through the new one.

Every change of a selector sends `net-plan` at once (it changes nothing and is
not recorded); the answer's errors and notes are shown in Japanese from
labels.json `ops.net_notes` (equal to `ops_contract.NET_NOTES_JA`), prefixed
with the device's label, and role names come from `ops.net_roles` (equal to
`ops_netroles.ROLE_LABELS_JA`). **反映** appears only for a plan without
errors for the roles now chosen. Its confirmation names each device whose
role changes ("USB LAN を「内部」から「外部（上流）」に"), says that the change
returns by itself unless 確定 is pressed within 3 minutes, and that a restart
of the node returns the previous assignment.

After `net_applied` the selectors give way to the applied roles, a countdown
updated every second, **確定** and **元に戻す**. When the countdown ends the
card says the change is being returned and reads `net-state` again; if the
pending apply is gone and this page did not confirm or undo it, it says so. A
`login_again` refusal shows its sentence and leaves the chosen roles and the
反映 button as they were. In a saved fixture the card shows only
`demo_no_operations`.

While an apply waits for 確定, a bar above the screen content shows on every
screen, M.I.O. 設定 included (owner decision 2026-12-12): 「ネットワークの割り当てを確定待ち　残り
M分SS秒」, **確定** (one press, the same `net-confirm`) and, off NOC,
**NOC で確かめる**. It is drawn from the last `net-state`, which the page
reads with the first view and every 30 s on any screen, so it survives moving
between screens and a reload, and az-opsd's pending apply decides when it
goes (confirm, undo, automatic return, or none pending in `net-state`), not
the page's own timer. A saved fixture has no `net-state` and never shows it.

The uplink shown after a confirmed change of uplink is read back from the
default route and the SSH peers, so it may still name the previous uplink
while the default route does; this is to be checked on the pilot (not
verified).

### Bandwidth limits on NOC (D6 d, D8, D7)

Status: **implemented, not verified** (unit tests and the stub DOM only,
`ui_ops_harness.js` mode `bw`; nothing has shaped traffic on a host).

This is the field console prototype's per-user bandwidth, brought under the
amended authority rule (ADR-0028 D8): the limits are standing settings an
operator chooses. Nexus never sets or changes them by itself, never from an
alert, and they never stand in for Edge, which remains the only authority
that restricts a source because of what it did. The card says so in one
line.

The card reads `bw-state` when NOC opens and every 30 s while NOC is shown.
It lists the devices that dnsmasq gave an address on the protected LAN, each
by the operator's name, the host name the device announced (`名乗り`) and its
address now; a device is identified by an opaque id (HMAC of its hardware
address with a key only `az-opsd` holds). No hardware address is shown, sent
or stored by Nexus. Each row has a name field (32 characters at most), a role
selector and, when something changed, **変更**; its confirmation names the
device and its address, the role and the role's ceilings, and says how to
undo it. A registered device also has **登録を外す**.

Below, each of the five roles (管理者, 運用者, 利用者, ゲスト, 制限付き; fixed in
`ops_contract.BW_DEFAULT_ROLES`) has a download and an upload selector with
fixed steps (制限なし, 256 kbps … 100 Mbps; the service accepts 0 or 32 to
1 000 000 kbit/s), and one more row chooses the role of a device nobody
registered (利用者 on a new node, owner decision 2026-12-12; 制限なし can be
chosen). **上限を反映** sends only the changed rows;
its confirmation lists each change as 「ゲスト」を下り 1 Mbps・上り 512 kbps から
下り 2 Mbps・上り 512 kbps に and says that a ceiling applies to each device of
the role, how to undo it, and that the console's own traffic is never
limited.

**上限をすべて止める** removes the limits and keeps the settings; **上限を再開**
puts them back. When the limits are not in force the card says why in one
sentence from labels.json `ops.bw_notes` (equal to `ops_contract.BW_NOTES_JA`),
for example when another qdisc is already on `br0`. Role names come from
`ops.bw_roles` (equal to `ops_contract.BW_ROLE_LABELS_JA`). In a saved
fixture the card shows only `demo_no_operations`. A typed name survives the
5-second redraw with its caret.

How `az-opsd` applies them, and how they live beside the decoy's shaping, is
in [operations](operations.md#bandwidth-limits-adr-0028-d6-d).

### Re-commissioning on NOC (D6 b, D7)

Status: **implemented, not verified.** Stub DOM only (`ui_ops_harness.js`
mode `recommission`). Every root step goes to the root helper of
[ADR-0031](adr/0031-console-recommissioning-signing.md) (accepted
2026-12-12; [operations](operations.md#console-re-commissioning-adr-0028-d6-b-adr-0031)).
On a node without the helper the card says so in one sentence and offers no
button.

The card reads `recommission-state` when NOC opens and every 30 s while it
is shown, and again after **確定** of network roles. It is drawn whenever
the state was read. When `az-opsd` says re-commissioning is `needed` (roles
were confirmed in this console after the last re-commissioning it recorded as
done; it cannot read the signed record itself) it shows when the roles were
confirmed, that the gateway observation may stop until the node is
commissioned again, and **組み直す** (mode `full`).

When nothing is needed and no run is in progress, the card says that the
roles confirmed here are already in the signed commissioning (or that no
roles were confirmed in this console; or, when `needed` could not be read,
that it does not know), shows the last completed run time
(`last_completed_at`) if there is one, and offers **承認を更新**: one press
and one confirmation that starts mode `renew`, which renews the activation
approval alone. The confirmation says that the approval is replaced while
the roles and the signed commissioning stay, that one signature on the
operator's workstation and two reboots are needed (made by the node itself
when `reboot` is `automatic`, by hand otherwise), and that **取りやめる**
before the replacement keeps the current approval. **組み直す** is not
offered then, and **承認を更新** is not offered while re-commissioning is
needed. Without the helper, or with network roles not yet confirmed, the
card says so in one sentence (`recommission_helper_absent`, `net_pending`)
and offers no button. Like the full run, the start needs a fresh login
(`login_again`) and a saved fixture performs nothing
(`demo_no_operations`).

A run lists its stages (済 / 次 / 処理中 / 再起動待ち / 未) from labels.json
`ops.recommission_stages` (equal to `ops_contract.RECOMMISSION_STAGES_JA`).
The current stage is one press, **進める：<stage>**, and one confirmation that
says what changes and how it is undone. A stage that needs a signature shows
what is signed (構成の下書き, 構成の提案 or 守りの承認), its SHA-256 and the
`--purpose` for `tools/operator_sign.py`, **署名用データを保存** (one press:
the payload is saved as a file; its showing is recorded), and one field for
the signature as text (`signature_hex`, 128 hex digits, which
`operator_sign.py` prints). A malformed signature is said in one sentence and
not sent; the field keeps its text across the 5 s repaint and after a
refusal of the signature, and is emptied after any other answer. The node
holds no signing key. While the helper works on a stage the card says so,
offers no press, and reads the state every 3 s. While the node waits for a
reboot, the card says the machine is being restarted (with the helper,
`az-opsd` asks login1) or, without it, to restart the machine, and to log in
again; it offers no press: `az-opsd` continues by itself once the new boot's
activation pass has run. From the press of a reboot stage with the automatic
reboot until a state read shows no wait for a boot, and while the run waits
for one, a request that reaches no server is said as 再起動しています。起動したらログインし直してください。
(on every card), not as the error that asks to press again; under the
card's own restart banner it is not repeated.

### M.I.O. settings (D6 c, D7)

Status: **implemented, not verified.** Unit tests and the stub DOM only
(`tests/unit/test_opsd_mio.py`, `ui_ops_harness.js` mode `mio`). Nothing has
run on a systemd host, no model host is in this build, and the advice unit is
off unless the signed lease names it.

The screen M.I.O. 設定 follows the field console prototype's tab. It reads
`mio-settings` when it opens and every 30 s while it is shown.

- **いまの状態** says what the next advice will use (端末内モデル with the
  models in the order they are tried, or モデルなし with the reason in
  Japanese and its code), whether that comes from a setting made on this
  screen, the pinned models with shortened digests, whether this boot granted
  the advice unit, that the model host (Ollama) is not in this build and is
  not granted before HG-05 is measured (ADR-0030 D5, Q4), that the external
  route is not available, and the newest advice from the read model's
  `mio_advice` section. When the advice unit is not granted a banner says so:
  the setting is still saved and used once the unit runs.
- **使い方を選ぶ**: 端末内モデル（この端末の Ollama）, モデルなし, and
  外部の AI（使う許可の仕組みができるまで選べません）, which is drawn
  disabled and cannot be picked. 端末内モデル is disabled when no pin file
  is loaded. Below, every allowlisted model with a tick and **先に試す**; a
  model the pins do not name is shown and cannot be ticked.
- **今の設定に戻す** puts the form back to what is in use; **反映** is enabled
  only for a change, and for 端末内モデル only with at least one model. Its
  confirmation names the setting before and after, says the next incident's
  advice uses it and earlier advice does not change, says how to go back
  (choose the earlier setting and apply again) and that Edge alone decides
  and blocks under any setting. The logged-in session is enough: no fresh
  login is asked (owner decision 2026-12-12, as ADR-0028 D4). The result is
  the code's sentence; the state and the operations record are read again
  afterwards.

What reaches the advice unit and how it is checked is in
[M.I.O. advice](mio-advice.md#the-operators-settings-adr-0028-d6-c).

## Enabling it on a node

```sh
sudo sh packaging/install.sh                   # creates run/ui-read/<leaf> (re-run after an upgrade)
sudo systemctl enable --now azazel-noc-observe.timer azazel-units-observe.timer
                                               # the observers (M24): not enabled by the installer
sudo systemctl enable --now azazel-ui.socket   # listens on 127.0.0.1:8443
systemctl is-active azazel-ui.socket           # must say "active" before a code is typed
azazel-nexus ui-login                          # as a member of azazel-operator
# open http://127.0.0.1:8443/ on this host and type the code
```

### When the UI is not running yet

`azazel-ui.service` is socket activated: it starts on the first connection
to `127.0.0.1:8443`, and only then publishes a code. After a reboot nothing
has connected yet, so the code file still holds the previous boot's code,
long expired, and no new one would appear until someone opened the page.

A running UI always holds a current code (a new one every 30 seconds, each
valid for 60), so `ui-login` takes "no current code" to mean "the UI is not
running". It then opens one connection to `127.0.0.1:8443`, sends nothing,
closes it (which starts the UI), prints that it is waiting, and reads the
file again every half second for up to 35 seconds. It prints the new code as
soon as it appears. The console launcher and `ui-login --raw` behave the
same; `--raw` puts the waiting line on stderr.

This needs no new privilege. Every local account can already connect to that
port (which is why the page asks for a login), the launcher already did so
(ADR-0028 D7), and the code is still read only from the operator group's file.
The connection goes to `127.0.0.1` only; `AZAZEL_UI_PORT` can name another
port, never another host. `src/azazel_nexus/ui_wake.py` is the one module of
the package allowed to import `socket`, and a static test pins it to that
single loopback connection. Starting the UI at boot instead was not chosen:
the service would run all the time whether or not anyone looked, and the
command would still fail after the service had been stopped.

When it still cannot show a code, it says why, once, and does not ask for a
retry that would change nothing:

| Message names | Cause | What fixes it |
|---|---|---|
| not in the `azazel-operator` group | the code's directory is unreadable for this account (it is not woken) | add the account to the group, then log in again |
| nothing listens on `127.0.0.1:8443` | `azazel-ui.socket` is not active | `sudo systemctl enable --now azazel-ui.socket` |
| no login code within 35 seconds | the UI started but failed, or could not write its file | `sudo journalctl -u azazel-ui.service -n 50` |
| dated in the future | the clock is not trusted | fix the clock |

The code is printed on stdout only; the waiting line and every refusal name
no code, and nothing is logged.

`azazel-nexus setup` shows the observer step (`operator-observers`) as
`needed` with the same command until both timers are enabled, and the UI
shows their sections as **観測なし（未有効化）** with the command among its next
steps. The daemons that write the other copies start with the activation
controller as before; until they run, the UI says absent for their copies.

`systemctl disable --now azazel-ui.socket azazel-ui.service` stops it. Nothing
else depends on it.

The console's operations (ADR-0028) need their own socket enabled as well;
without it every operation answers `ops_unavailable`:

```sh
sudo systemctl enable --now azazel-opsd.socket   # az-opsd starts on the UI's first request
```


## Opening the console logged in (ADR-0028 D7)

Status: **implemented; tested with a stub browser and a stub page only.** It has
not run on the target hardware or with an operator.

The owner's direction of 2026-12-12 is that the console must be usable by an
operator who is not a specialist, under stress, with no added steps
([ADR-0028](adr/0028-operator-console-operations.md) D7), while the login stays
the guard against other local processes that can reach `127.0.0.1:8443` (D4).
At the node's own screen the login is therefore done by a launcher, not typed.

### What the operator sees

* **When the desktop starts**, the browser opens on the console's first screen,
  already logged in. No login screen, no code.
* **When the session ends** (10 minutes without the page open, or 60 minutes
  after the login), the page shows the login screen with
  「セッションが終了しました。デスクトップの「Azazel-Nexus コンソール」を押すと、もう一度ログインします。」
  One press of that desktop icon opens the console logged in again, in a new
  tab. A tab still showing the login screen gives way to the console as soon
  as it is shown again (it re-reads its session when it becomes visible).
* **When an operation needs a fresh login** (network roles and
  re-commissioning, ADR-0028 D4: a login made in the last 15 minutes; the
  server side is a separate change), the same press gives one.
* **When the launcher cannot log in** (the account is not in
  `azazel-operator`, or the UI is stopped), it opens the ordinary login page,
  whose form and messages are unchanged.

### Installing it for a desktop user

`packaging/install.sh` puts three files under `/usr/share/azazel/console/` and
changes no user's desktop: the launcher `azazel-nexus-console`, the entry
`azazel-nexus-console.desktop` and its icon. For the desktop user who runs the
console (a member of `azazel-operator`):

```sh
mkdir -p ~/.config/autostart ~/.local/share/applications
cp /usr/share/azazel/console/azazel-nexus-console.desktop ~/.config/autostart/
cp /usr/share/azazel/console/azazel-nexus-console.desktop ~/.local/share/applications/
# optional: a desktop icon, where the desktop shows ~/Desktop
cp /usr/share/azazel/console/azazel-nexus-console.desktop ~/Desktop/
```

The launcher opens the default browser (`x-www-browser`, then `firefox`, then
`xdg-open`). For a kiosk, change the copied entry's line to
`Exec=/usr/share/azazel/console/azazel-nexus-console --kiosk` (Firefox in kiosk
mode). In kiosk mode the desktop icon is hidden behind the browser, so logging
in again means leaving the kiosk first; keep that in mind before choosing it
for an unattended screen.

### What the launcher does, and why it is safe

1. It reads the code with `azazel-nexus ui-login --raw`: the same file
   (`2750 azui:azazel-operator`), the same strict reader and the same clock
   checks as `ui-login`. It gets a code only where that account could already
   run `ui-login`. No new privilege, account, group, unit or socket.
2. If no fresh code is readable (the UI has not started yet: it is socket
   activated, and publishes its first code on the first connection),
   `ui-login --raw` itself opens one connection to `127.0.0.1:8443`, sends
   nothing, closes it, and reads again for up to 35 seconds
   ([above](#when-the-ui-is-not-running-yet)).
3. It writes a small redirect page into a new private directory (`mktemp -d`,
   `0700`, under `$XDG_RUNTIME_DIR`; the page is `0600`) and gives the browser
   only that file's path. The code is never an argument of a process, because
   any account can read a process's arguments in `/proc`. The page sends the
   browser to `http://127.0.0.1:8443/#login=<code>` and is removed two minutes
   later, when the code has long expired.
4. The page (`app.js`) takes `#login=<code>` when its script runs, removes it
   from the address with `history.replaceState` before its first request, and
   posts the code to `/api/login` exactly as the login form does (same CSRF
   token, same `Origin` check). If the server refuses, the ordinary login form
   is shown with the ordinary message. A fragment that is not exactly
   `login=<code>` is removed and ignored. The CSP, the `textContent`-only rule
   and the server are unchanged.
5. Nothing prints or logs the code: not the launcher, not `ui-login --raw`'s
   refusals (stderr, no code), not the page. The server's own refusal of a
   query string still holds; the fragment is never sent.

The code keeps its properties: one use, 60 seconds, the throttle. What the
fragment adds: the browser may keep the URL with the code in its global
history (the redirect page is a navigation; *(not checked in Firefox)*). By
then the code has been redeemed or has expired, so the entry opens nothing.
Two presses within a few seconds can read the same code; the second tab then
shows the login form with the ordinary message, and pressing again works.

### Viewing from another machine over SSH

The owner views the console from a Mac through an SSH tunnel. With the tunnel
open (`ssh -L 8443:127.0.0.1:8443 NODE`), this one line logs in without showing
the code (the account on the node must be in `azazel-operator`):

```sh
ssh NODE azazel-nexus ui-login --raw | xargs -I{} open "http://127.0.0.1:8443/#login={}"
```

`--raw` prints the code alone and puts a refusal on stderr, so the pipe gets a
code or nothing, and `xargs` runs nothing on nothing. The code never appears in
the shell history or on the terminal. On the Mac it is for a moment an argument
of `open` (any local account there can see it while `open` runs); on a Mac that
others also use, run `ssh NODE azazel-nexus ui-login` and type the code
instead. Through the tunnel the page's `Host` is still `127.0.0.1:8443`, so the
UI accepts it as before.

### Not done

* **Zero presses.** The page cannot mint a code, and a channel through which it
  could ask the launcher for one would also answer any other local process that
  reached it, which is exactly what the login guards against. Two directions
  that could work are left as proposals: a launcher that reopens the page
  shortly before the 60-minute limit (a new tab each time), or a browser
  extension with native messaging, which only that extension can call. Neither
  is implemented.
* The fresh-login requirement of ADR-0028 D4 is server work on its own branch;
  this change only makes the press that satisfies it a single one.
* Not run on the pilot machine, with its Firefox, or with an operator.

## Demonstration with a fixture

A fixture is a saved status read model. Every screen then carries the banner
"fixture 表示：保存済みの read model を表示しています。このノードの現在の状態ではありません。"
and the RECOVERY screen says `not_in_fixture`, so a demonstration cannot be
mistaken for a node's state. The repository ships one:
`tests/fixtures/ui/demo-status-view.json` (the `loop` scenario of
`tests/unit/test_status_view.py`: fresh snapshots, three incidents, a broken
chain).

With systemd's tool (Debian package `systemd`):

```sh
mkdir -p ~/ui-demo
systemd-socket-activate -l 127.0.0.1:8443 \
  az-ui --fixture tests/fixtures/ui/demo-status-view.json \
        --login-file ~/ui-demo/login-code.json
```

Without it, the repository's helper does the same thing (binds 127.0.0.1
only, places the socket at fd 3, sets `LISTEN_PID`/`LISTEN_FDS` and execs
the command):

```sh
python3 tools/ui_socket_activate.py --port 8443 -- \
  python3 -m azazel_nexus_runtime.ui_serve \
  --fixture tests/fixtures/ui/demo-status-view.json \
  --login-file ~/ui-demo/login-code.json
```

Then read the code and log in:

```sh
python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["code"])' ~/ui-demo/login-code.json
# open http://127.0.0.1:8443/ and type it
```

`--login-file` only moves where the code is written, for a demonstration
without the installed leaf; the unit passes no argument. In a container,
publish the port to the host's loopback only (`-p 127.0.0.1:8443:8443`) and
note that the UI then sees the host as `127.0.0.1:8443` in `Host`.

## Open questions for the owner

* TLS and stronger authentication (WebAuthn or client certificates, as the
  specification describes for 8443) for a later stage; loopback HTTP is the
  first stage, and `Secure` cookies are therefore not possible.
* ~~Whether `azui` should read snapshots through a dedicated read-only group~~:
  decided by default in [ADR-0007](adr/0007-ui-read-leaves.md) (proposed):
  per-writer copies in `azui`-group leaves, no new group.
* Whether to keep the UI ungoverned (the default here, so the setup and
  recovery screen works before activation) or to govern it.
* The unit name (`azazel-ui.service`; the specification says
  `azazel-uid.service`).
* Whether interface names may ever be shown (inventory-confidentiality §6;
  they are not).
* Japanese fonts for a kiosk (`fonts-noto-cjk`) are a deployment choice.

The UI also assumes the change that removes `azui` from the default
`SERVICE` principal resolution (Nexus#355): without it, daemons that accept
`SERVICE` would classify `azui` as a service account. `azui` is given no
group, so it cannot reach those daemons' sockets in either case.
