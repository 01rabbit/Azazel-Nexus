# The Edge-directed decoy (ADR-0029)

Status: **implemented, not verified.** Code, rendered units and unit tests
(`tests/unit/test_decoy.py`) only. Nothing here has run on a systemd host or
on the target hardware, and Edge's acceptance of the separation evidence
written here has not been checked against Edge's source. The owner decided
on 2026-12-12 that both, and the WAN Suricata running without root, are
tested on the pilot after merge; until then they stay not verified. Not
part of first
light: no first-light step depends on it, and it stays off unless the signed
lease names its units.

[ADR-0029](adr/0029-edge-directed-decoy.md) brings back the decoy that the
field prototype ran (`tools/edge_decoy` on `proto/field-console-netroles`),
rebuilt to the product's rules. Edge alone decides each redirect (D2). This
build ships the parts that answer a redirect Edge has already made; nothing
in Nexus asks Edge to redirect, chooses a source or starts Edge.

```
upstream attacker --80/8080--> gateway (WAN)
  azazel-wan-suricata      EVE alert, severity 2 (sids 9100001-9100003)
  Edge (enforcing; Edge's own unit, First Defense #513)
                           reads the alert, redirects that source and port to
                           18080, lets the redirect expire; refuses
                           without fresh separation evidence
  azazel-decoy-{ssh,http}.socket   systemd listens on 12222 and 18080
  azazel-decoy             answers on the passed sockets; no network of its own
  azazel-decoy-shape       nft table inet azazel_decoy: decoy replies on NATed
                           flows get skb mark 0x2e; htb 64 kbit/s + netem
                           650+-120 ms on the WAN egress for that mark only
  azazel-decoy-evidence    writes Edge's separation evidence every minute,
                           only while it holds
```

## Parts and privileges (D3, D4)

No part runs as root. Each is pinned whole in
`hardening.ServiceProfile._check_decoy_unit`, so a wider declaration fails
before a unit file can be rendered.

| Unit | Account | Privilege | Why |
| --- | --- | --- | --- |
| `azazel-decoy-shape.service` | `azdecoyshape` | `CAP_NET_ADMIN` (bounding and ambient), `AF_UNIX AF_NETLINK` | loads the nft table and the WAN qdisc through `nft`, `tc` and `ip`; removes both when it stops |
| `azazel-decoy.service` | `azlure` | none, `AF_UNIX` only, `PrivateNetwork=yes` | accepts on the two listeners systemd passes it; can open nothing; writes its records and its host key |
| `azazel-wan-suricata.service` | `azwanids` | `CAP_NET_RAW CAP_NET_ADMIN` (bounding and ambient), `AF_UNIX AF_NETLINK AF_PACKET` | an `AF_PACKET` ring on the WAN; no internet family |
| `azazel-decoy-evidence.service` | `azdecoyproof` | none, `AF_UNIX` only, `PrivateNetwork=yes` | reads world-readable procfs: `/proc/<pid>/status`, `/proc/<pid>/net/dev`, `/proc/1/net/tcp{,6}` |

The separation evidence's "narrowest read" (D4) is that procfs read. Another
account can read `/proc/<pid>/net/dev` of a process in a separate network
namespace, but not `/proc/<pid>/ns/net`; this was checked in a container,
not on the target host. The check therefore compares interface tables (the
decoy's namespace holds `lo` alone, the host's holds the WAN interface) and
the host's listener table, instead of the prototype's namespace link and
TCP connection. The record keeps the prototype's schema
(`azazel-edge/decoy-separation/v1`) with `ingress_path_check.result` set to
`reachable` when the decoy ports listen on the host; whether Edge 0.2.0
accepts it unchanged is not verified.

## The decoy's answers

- SSH (12222): a real SSH handshake through paramiko (owner decision
  2026-12-12, ADR-0029 Q6), with Debian 13's OpenSSH identification
  (`SSH-2.0-OpenSSH_10.0p2 Debian-7`) and the decoy's own ECDSA P-256 host
  key. The decoy generates the key on its first start into
  `/var/lib/azazel/decoy-state/ssh_host_ecdsa_key` (`azlure`, directory
  0700, file 0600) and refuses to start on a key file that is a link, is
  not its own or is readable by others. Only `password` is offered, every
  password fails, and no channel is ever opened, so nothing runs and
  nothing is relayed. One connection keeps one username, as with OpenSSH;
  at most six passwords per connection and eight SSH connections at once.
  paramiko's log is discarded. Under a `PR_SET_MDWE` restriction like
  `MemoryDenyWriteExecute=yes` the handshake ran in a container; it has not
  run under the rendered unit on a systemd host.
- HTTP (18080): a router login page on GET; a POST or a Basic
  authorization is refused with 401.

paramiko, with its closure (bcrypt, cryptography, cffi, pycparser, PyNaCl,
invoke), is pinned exact in `runtime/pyproject.toml` and hash-pinned in both
offline locks. Each wheel is the one pip picks in a Debian 13 CPython 3.13
container of that architecture, and each hash matches PyPI's.

## Governance (D8)

The four services are governed units (`CORE_UNITS`, tier `EDGE_BASELINE`;
accepted by the owner on 2026-12-12, ADR-0029 Q7):
in the activation policy allowlist, grantable, guarded by this boot's grant
marker and `Requires=`/`After=` the controller. The library withholds them
unless the node has a signed gateway path (the same check as the gateway
producer) and a launchable Edge. The installer enables them with a runtime
mask like the other grantable units, so they start only when this boot's
pass wrote their markers, which it does only when the policy and the signed
approval name them. The sockets have no `[Install]` section and carry the
decoy's grant condition; only the granted decoy pulls them in.

The sockets are ordered `After=azazel-activated.service`, with
`DefaultDependencies=no` (the default `Before=sockets.target` would close a
cycle through the controller's `After=basic.target`) and an explicit
`Before=`/`Conflicts=shutdown.target`. Without that order the boot started
them as soon as the decoy's `Requires=` pulled them in, before the pass had
written the marker: the condition failed, a skipped socket does not fail
`Requires=`, and the decoy then refused to start without its listeners
(`az-decoy: refused: listeners`). This was seen on the pilot machine on
2026-12-12, the first time the decoy was granted. The order is
*implemented*; it has not yet been run on the target hardware.

The first-light policy names none of them.

## Records (D6, owner Q4)

One JSON line per connection (`azazel-nexus/decoy-record/v1`) in a daily
segment under `/var/lib/azazel/decoy-records` (`azlure`, 2750): the time, the
service, the decoy port, the port the attacker was going to when conntrack
still knows it, the outcome, the username (escaped printable ASCII, at most
64 characters) and the password's length in bytes; for SSH also each
attempt's username and password length (`attempts`). Never the password, a
request body or the source address. The decoy removes segments older than 30 days
at start and at each new day.

Status reads the records as counts only (`decoy_records` section of the read model,
`src/azazel_nexus/decoy_records.py`): over the last 24 hours, the number of
connections, per service and per outcome, how many came through Edge's
redirect (`redirected_from_port` present), how many login attempts, and the
newest time. It never carries a username, a password length or a single
record, and it opens no incident (D6). A segment that is a link, larger than
the decoy's own limit or unreadable is refused whole; a malformed line is
counted as rejected. `azazel-nexus status` prints the line only once the
records directory exists. The console shows the counts beside the audit
card of the loop, as information and never as health. Usernames are shown
on no screen (owner decision 2026-12-13).

The UI cannot read the records directory. The decoy itself writes the same
counts, and nothing else, every 60 seconds as the UI's copy
(`azazel-nexus/decoy-records-ui/v1`) in `/var/lib/azazel/run/ui-read/decoy-records`
(`azlure:azui`, 2750, an optional write path of its unit), as the M.I.O.
advice unit writes its own copy (owner decision 2026-12-13). The UI reads it
strictly and calls a copy older than 180 seconds stale. A failed write never
stops the decoy. **Implemented, not verified** on the target hardware.

## The decoy's contacts in the intake (D6, owner Q12, Q13)

The decoy opens no socket (D3), so it hands its contacts to the intake as a
file. Every 60 seconds, beside the UI's copy, it writes
`/var/lib/azazel/run/decoy-handoff/contacts.json`
(`azazel-nexus/decoy-handoff/v1`, `azlure:azlure-intake`, 2750, file 0640;
`src/azazel_nexus/decoy_intake.py`). The file holds the newest 512 contacts
of the last 24 hours. Each contact has an id (the record's day and line), its
time, service, decoy port and outcome, whether Edge redirected it, and the
length of each password tried. There is no username and no password: the
usernames stay in the decoy's own 30-day records.

`az-edge-intaked` carries `azlure-intake` as its only supplementary group and
reads the file every 15 seconds. The reader refuses anything outside the
shape, and any key that names a user, a login or a password. Each contact
not yet recorded goes into the intake's own ledger leaf
`/var/lib/azazel/edge-intake/decoy-contacts` as `decoy.contact`, in its own
chain and apart from the incident ledger the explainer reads, so Nexus opens
no incident from it. When more contacts came between two reads than the
file holds, a `decoy.contact.gap` row records it. The intake's status
snapshot counts the contacts it recorded since it started
(`decoy_contacts`), and the console shows that count on the decoy card. A
missing file is no refusal. A refused file is counted
(`decoy_contacts_refused`), and Edge's intake goes on either way.
**Implemented, not verified** on the target hardware.

## Edge's configuration

`packaging/decoy/edge-redirect-policy.yaml`, installed to
`/etc/azazel/decoy/edge-redirect-policy.yaml`, is the proposed alpha web-only
policy (80 and 8080 to 18080) with the separation evidence path
`/run/azazel-decoy-evidence/decoy-separation.json`. It is a file for Edge to
read. The WAN Suricata writes EVE to `/var/lib/azazel/wan-suricata/eve.json`
(group `azedge`). Edge's enforcing unit and its protected flows are Edge's
(First Defense, #513) and are not in this build.

### Alpha SSH hold (#653)

Only the two web mappings are prepared. Both unsupported-port fallbacks
are notify. The retired scan setting is omitted. Independent throttle
decisions still require a management veto. Keep both socket units, evidence
checks and direct-access protections while legacy leases may exist. SSH
listener support is retained. No new SSH diversion is requested by this
policy. This does not clear old rules or connections.

**Do not deploy this change alone.** A policy difference must stop the R3
in-place procedure. Do not silently replace it. Require independent OS
containment, verification of effective Edge behavior and reconciliation
of existing leases first. See the [OS boundary proposal](management-boundary-review.md).

Three settings of Edge's enforcing unit follow from this build's files. All
were found on the pilot on 2026-12-13, when Edge read no alert and then
refused every redirect.

- The unit needs `SupplementaryGroups=azedge`. Edge runs as root with only
  `CAP_NET_ADMIN`, so it cannot read past the EVE file's mode (`0640`, group
  `azedge`) without the group. Without it Edge reads no alert at all and
  logs no error.
- The unit needs `AZAZEL_DECOY_EVIDENCE_OWNER=azdecoyproof`. The separation
  evidence is written by `azdecoyproof`, not root, and Edge trusts an
  evidence file only from root or its own user unless this names one more
  owner ([Azazel-Edge#632](https://github.com/01rabbit/Azazel-Edge/pull/632),
  released as Edge Core 0.2.1 by
  [Azazel-Edge#633](https://github.com/01rabbit/Azazel-Edge/pull/633); 0.2.0
  ignores the setting). Without it Edge decides the redirect and refuses it with
  `decoy_separation_evidence_untrusted:untrusted_owner`. Edge resolves the
  name once at start, so `azdecoyproof` must exist before Edge starts.
- The unit needs `AZAZEL_DECOY_REACHABILITY=evidence`. Before a redirect,
  Edge by default connects to the decoy port itself, but this build's nft
  table `azazel_decoy` (below) drops every contact with the decoy that did
  not arrive through the redirect, so that probe always fails. With the setting, the separation
  evidence's ingress path check stands in for the probe
  ([Azazel-Edge#634](https://github.com/01rabbit/Azazel-Edge/pull/634),
  released as Edge Core 0.2.2 by
  [Azazel-Edge#635](https://github.com/01rabbit/Azazel-Edge/pull/635); 0.2.1
  and earlier ignore it). Without it Edge decides the redirect and refuses it
  with `decoy_unreachable`. That check reads the listener table, not a
  connection (`decoy_evidence.py`), so this is all Edge then knows about
  whether the decoy answers.

Edge also needs its own nft table, and no installer creates it: Edge's
design leaves it to the deployment ("the deployment declares the owned
chain", Azazel-Edge `docs/architecture/scoped-temporary-actions.md` §1.4),
Edge's installer does not write it, and this build does not either. The
operator declares exactly Edge's three lines, and nothing else, in
`/etc/nftables.d/azazel-edge.nft`:

```
add table inet azazel_edge
add chain inet azazel_edge throttle { type filter hook prerouting priority -150; policy accept; }
add chain inet azazel_edge prerouting { type nat hook prerouting priority -100; policy accept; }
```

and includes it from `/etc/nftables.conf` after the gateway file, because
that file starts with `flush ruleset`: a reload of `nftables.service`
removes every table it does not declare again. Apply it at once with
`sudo nft -f /etc/nftables.d/azazel-edge.nft`. The chains are empty with
`policy accept`; only Edge inserts rules into them, each a lease that Edge
removes when it expires. Without the table Edge decides the redirect and its
`nft insert` fails. On the pilot on 2026-12-13 the release of that failed
lease then stayed `retry_pending` (`nft readback failed`), and the next
redirect of the same flow was refused (`resource has an unconfirmed lease`)
until the table existed and Edge's retry released it.

## Residue (D7)

The removed design used the same table name. `tools/retired_residue_live.py`
accepts a live `inet azazel_decoy` table only when `nft -j list table`
shows exactly this product's table (its comment and its two chains,
`contact_police` and `reply_mark`); the removed design's table, or anything
else under the name, is still refused. The shaping unit itself refuses to
replace a table of that name that is not its own. The file check
(`retired_deception`) is unchanged: none of this build's names is one it
refuses, and the removed design's namespace, `azdecoy`, AppArmor profiles,
units and directories are still refused beside it. A firewall configuration
that would load the table at boot is still refused; this product never
persists it.

## Not in this build

- Intake of Edge's redirect decisions (D6). It waits for the shape First
  Defense (#513) defines (owner Q14). Edge's release ledger and enforcement
  evidence are root's files with mode `0600`, and the intake still refuses
  Edge events that are not observe-only. The console says that Edge's own
  redirect counts are not shown yet.
- Binding the WAN interface to the commissioned upstream role. The shaping
  unit takes the interface of the IPv4 default route, as the prototype did.
  At boot it waits up to 15 seconds for that route and the WAN's address
  before it refuses ([ADR-0033](adr/0033-gateway-observation-late-uplink.md)).
- Edge's enforcing unit and protected flows (#513).
- Retiring `tools/edge_decoy` from the pilot machine (the ADR's consequence),
  which happens once this build's decoy runs there.
