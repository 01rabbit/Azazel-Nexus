# Prototype deception loop (proto branch only)

Owner decision, 2026-12-10: rebuild the original Azazel flow for the field
demonstration. This directory is a prototype exception on
`proto/field-console-netroles`. It is not part of the product. On `main`,
ADR-0012 still applies, and a design ADR is needed first.

```
upstream attacker ──22/80──▶ gateway (WAN)
   azazel-wan-front        the ordinary side: a plain page on 80/8080 (socket-
                           activated, no network of its own); 22 is the host's sshd
   azazel-wan-suricata     watches the WAN: a port scan marks the source for
                           15 min; when it then reaches 22 (sid 9100002) or 80/8080
                           (9100003), or opens 6+ SSH connections in 60 s (9100001)
                           → EVE severity 2
   azazel-edge-enforce     Azazel-Edge core (the deployed 0.2.0 binary, enforcing):
                           severity 2 → nft redirect of that source+port only,
                           lease 120 s, removed by Edge itself; protected flows
                           (/etc/azazel-edge/protected-flows.yaml) are never touched
   azazel-lure-decoy-*.socket  systemd listens on 12222/18080 (the redirect targets)
   azazel-lure-decoy       tools/lure with PrivateNetwork=yes (its own network
                           namespace, loopback only): answers the passed sockets: SSH
                           with a real handshake (paramiko), the host's banner and a
                           password prompt that always fails (records usernames and
                           password lengths, never passwords), and a router login;
                           can open nothing itself
   table inet azazel_decoy replies on redirected flows get skb mark 0x2e (not the ct
                           mark, which Edge reserves); attacker input is policed
   tc on the WAN egress    mark 0x2e → htb 64 kbit/s + netem 650±120 ms (normal),
                           as Gadget delays only the attacker's decoy replies
   azazel-decoy-evidence   every minute: writes Edge's decoy separation evidence
                           only after checking the namespace and the decoy's answer;
                           withdraws it otherwise (Edge then refuses)
   azazel-edge-incidents   every 10 s: Edge's record + the decoy's counts → incidents
                           (no address) that the M.I.O. advice watcher reads
```

No network interface is added. Nexus binds the host's interface inventory
at commissioning. A veth made activation refuse the node
(`inventory_binding` missing, `health_not_established`), and while it was
being created the observation watch withdrew the gateway observation. Both
recovered after the veth was removed and the node was rebooted.

Nexus (the field console) reads Edge's own decision record, the redirect
rules that are in force, and the decoy's records. It shows them and changes
nothing.

Install: write `/etc/azazel-edge/protected-flows.yaml` from the example
(root 0600, with the operator's address as `management`), then run
`sudo sh tools/edge_decoy/install.sh` from the repository root and reboot.
`netroles.py` opens 22/80/8080 upstream and accepts 12222/18080 only for
NATed (redirected) flows.

Test from another host on the upstream side (not a protected address):
`sh tools/edge_decoy/attack_drill.sh <gateway-upstream-address> scan`, or
`... brute`. By hand: `nmap -sT <address>`, then `ssh <address>` (the
password prompt refuses every password) and `http://<address>/` (the router
login page instead of the plain page). The console's Deception card and the
M.I.O. advice show what Edge did. The decoy has its own host key, so a client
that connected to the real sshd before warns that the key changed.

The Edge 0.2.0 source is not in the local repositories. The behaviour here
was confirmed against the binary: a dry run, then a live run with a test
source. It was not checked against the source.
