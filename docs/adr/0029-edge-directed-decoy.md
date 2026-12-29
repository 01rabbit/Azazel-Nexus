# ADR-0029 · An Edge-directed decoy in the product

> Owner amendment, 2026-12-30 (F8, unsigned candidate): the Web-only
> listener supersedes the SSH listener and key-generation provisions below.
> Only HTTP 18080 is passed. Keep management SSH 22 separate, retain guards
> on the retired port and reject evidence with a stale 12222 listener.
> This does not authorize upgrades or hardware deployment.

Status: **accepted (2026-12-12), owner decision** (all questions answered as
recommended). Implementation: [deception](../deception.md), **implemented,
not verified** (units, governance, decoy, table and delay, WAN Suricata,
separation evidence, residue check); status and the console show counts of
the decoy's records, the decoy writes a counts-only copy for the UI, and
the intake records its contacts, without usernames, as their own class
(2026-12-13); Edge's redirect decisions wait for First Defense (#513). It answers the owner's choice of 2026-12-12 to make the decoy that
runs on the pilot machine part of the product, instead of a prototype that
the installer refuses.

## Context

[ADR-0012](0012-remove-deception.md) removed Deception Lite on 2026-12-02: the
decoys, their namespace and network helper, the AppArmor profiles, the
`azdecoy` account, the exposure tier, approval v3, loop stage I4 and HG-06.
The installer and the activation pass refuse a host that still carries any of
it (`retired_deception`).

On 2026-12-10 the owner had the original Azazel flow rebuilt as a prototype
for a field demonstration (`tools/edge_decoy`, PR #540, not merged). It ran
on the pilot machine and was shown to the owner's management:

```
upstream attacker ──22/80──▶ gateway (WAN)
  WAN Suricata          scan then contact, or an SSH burst → EVE severity 2
  Azazel-Edge (enforcing)  severity 2 → nft redirect of that source and port
                        only, to the decoy's socket; lease 120 s, removed by
                        Edge itself; protected flows are never touched
  decoy (socket-activated, PrivateNetwork=yes, no capability)
                        SSH with a real handshake and a password prompt that
                        always fails; a router login page on HTTP; records
                        usernames and password lengths, never passwords
  delay                 the decoy's replies on redirected flows only:
                        htb 64 kbit/s + netem 650±120 ms on WAN egress
  separation evidence   checked every minute; Edge refuses to redirect
                        without fresh evidence
```

Edge decides every redirect. This matches the direction of
[ADR-0015](0015-after-first-light-linked-loop.md): Deception returns
"directed by Edge decisions" and "changes no authority".

ADR-0023 (PR #539, proposed, not on `main`) is a
different and smaller design, a contact port that records and closes. It is
neither accepted nor replaced by this ADR.

Because the prototype's nft table has the name the removed design used
(`inet azazel_decoy`), the product installer refuses the pilot machine on
every install; the table is removed by hand and restored after each install.

## Decision (proposed)

D1. **The product carries an Edge-directed decoy.** It is the prototype's
flow above, rebuilt to the product's rules. ADR-0012 is partly superseded:
the decoy, its table and its delay return; the namespace helper, the
`azdecoy` account, AppArmor, the exposure tier, approval v3 and HG-06 stay
retired. Loop stage I4 returns as "Edge redirected; the decoy answered".

D2. **Edge alone decides.** Nexus never redirects, never asks Edge to
redirect, and never chooses a source. Edge redirects only with fresh
separation evidence and only flows its own policy selects; protected flows
are never redirected. When Edge is absent or not enforcing, there is no
redirect and the decoy receives nothing.

D3. **The decoy holds no privilege and no network of its own.** Socket units
bind the redirect targets; the decoy service runs as its own account with
no capability and `PrivateNetwork=yes`, answers only the sockets systemd
passes it, and can open nothing.

D4. **The other parts hold the least each needs, never root.**

| Part | Account | Privilege |
| --- | --- | --- |
| Decoy table and delay (setup) | own account | `CAP_NET_ADMIN` |
| WAN Suricata | own account | `CAP_NET_RAW`, `CAP_NET_ADMIN` |
| Separation evidence | own account | the narrowest read the check needs, named in the implementation PR |
| Decoy | own account | none |

A part that cannot work without root is named in the implementation PR for
the owner, as in ADR-0028 D3.

D5. **The delay applies only to the decoy's replies on flows Edge
redirected.** It is part of how the decoy answers, set by a fixed policy, not
a decision about any source; it never touches another flow.

D6. **Records.** The decoy's records (time, port, username, password length,
never the password) and Edge's redirect decisions go to intake as their own
record classes; status and the console show them. Nexus opens no incident
of its own from them.

D7. **The residue check changes.** The installer and the health check accept
the decoy table, units and accounts that this product installs and manages,
and still refuse the removed design's residue (namespace, `azdecoy`,
AppArmor profiles, approval v3 state).

D8. **Off by default.** The decoy runs only when the signed lease names its
units, like other grantable units, and only on a gateway whose Edge is
enforcing.

## Prerequisites

- Edge enforcing on the gateway: First Defense
  ([#513](https://github.com/01rabbit/Azazel-Nexus/issues/513)). First light
  runs Edge observe-only, so the decoy receives nothing there.
- The owner's explicit decision to build this before first light
  ([#478](https://github.com/01rabbit/Azazel-Nexus/issues/478)) completes
  (AGENTS.md: no new runtime before first light without it).

## Owner decisions (2026-12-12)

- Q1. Build it before first light completes: **yes**. It stays off by default
  (D8) and first light runs without it; no first-light step depends on it.
- Q2. Edge 0.2.0's enforcing mode with the prototype's redirect policy
  (22 → decoy SSH, 80 and 8080 → decoy HTTP) is the product's First Defense
  configuration on the gateway: **yes**.
- Q3. The delay keeps the prototype's values (htb 64 kbit/s, netem
  650±120 ms): **yes**.
- Q4. The decoy's records (usernames and password lengths, never
  passwords) are kept **30 days**, then removed by the product.
- Q5. ADR-0023's contact port is **closed**; this ADR replaces it.

### On the display of the records (2026-12-13, PR #607)

- Q10. Usernames are shown on no screen; status and the console show
  counts only: **yes**.
- Q11. The UI's copy of the counts is written by the decoy itself (the
  `azlure` side, like the M.I.O. advice unit's own copy), counts only, in a
  UI read leaf, so `azui` needs no read access to the records: **yes**.
- Q12. The decoy's contacts reach the intake as a file the decoy writes
  (like its UI copy; it opens no socket, so D3 holds), readable through a
  dedicated group only the intake carries. `az-edge-intaked` records them in
  its own `decoy-contact` record class; Nexus opens no incident from them:
  **yes**.
- Q13. That file and the intake ledger carry no username at all: time,
  service and port, outcome, the length of each password tried, and whether
  Edge redirected the flow. Usernames stay only in the decoy's own 30-day
  records: **yes**.
- Q14. Edge's redirect decisions and their outcomes wait for the shape
  First Defense (#513) defines; no Edge change and no amendment of ADR-0024
  now. The console says that Edge's own redirect counts are not shown yet:
  **yes**.

### On the implementation (2026-12-12, PR #567)

- Q6. paramiko becomes a runtime dependency, pinned exact with its closure
  in `runtime/pyproject.toml` and hash-pinned in both offline locks, so the
  decoy's SSH completes a real handshake with its own host key and refuses
  every password, as the prototype did: **yes**.
- Q7. The four services are governed at tier `EDGE_BASELINE` (approval v2;
  v3 stays retired) and are withheld unless the node has a signed gateway
  path and a launchable Edge: **accepted**.
- Q8, Q9. Whether the WAN Suricata runs without root, and whether Edge
  accepts the separation evidence as written, are tested on the pilot after
  merge and stay **not verified** until then. If Suricata needs root, root
  is not added; that part stops and returns to the owner (D4).

## Consequences

- AGENTS.md "Removed: do not rebuild" gains an exception for this decoy;
  ADR-0012 gets a dated note; ADR-0015 and the Temporal Advantage handoff
  record that I4 returns.
- New listening surface on the WAN side (the redirect targets accept only
  NATed, redirected flows) and a new packet reader (Suricata).
- The field console prototype's `tools/edge_decoy` is retired from the
  pilot machine once the product's decoy runs there.

## Zero-trust check

| Control | Met by | Gap |
| --- | --- | --- |
| Isolation per identity | one account per part; decoy without network | — |
| Least agency | Edge decides; parts hold named capabilities | Suricata reads all WAN packets |
| Deny by default | off unless the lease names it; no redirect without fresh evidence | — |
| Every operation recorded | Edge's decisions and decoy records to intake | retention open (Q4) |
| No static key | — | not applicable |
