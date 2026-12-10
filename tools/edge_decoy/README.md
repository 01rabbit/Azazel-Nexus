# Prototype deception loop (proto branch only)

Owner decision, 2026-12-10: rebuild the original Azazel flow for the field
demonstration. This directory is a prototype exception on
`proto/field-console-netroles`. It is not part of the product. On `main`,
ADR-0012 still applies, and a design ADR is needed first.

```
upstream attacker ──22/80──▶ gateway (WAN)
   azazel-wan-suricata     watches the WAN: port scan + touch of 22/80/8080,
                           SSH brute force → EVE severity 2
   azazel-edge-enforce     Azazel-Edge core (the deployed 0.2.0 binary, enforcing):
                           severity 2 → nft redirect of that source+port only,
                           lease 120 s, removed by Edge itself; protected flows
                           (/etc/azazel-edge/protected-flows.yaml) are never touched
   azazel-lure-decoy-*.socket  systemd listens on 12222/18080 (the redirect targets)
   azazel-lure-decoy       tools/lure with PrivateNetwork=yes (its own network
                           namespace, loopback only): answers the passed sockets as
                           OpenSSH and a router login; can open nothing itself
   table inet azazel_decoy replies on redirected flows get skb mark 0x2e (not the ct
                           mark, which Edge reserves); attacker input is policed
   tc on the WAN egress    mark 0x2e → htb 64 kbit/s + netem 250±80 ms
   azazel-decoy-evidence   every minute: writes Edge's decoy separation evidence
                           only after checking the namespace and the decoy's answer;
                           withdraws it otherwise (Edge then refuses)
```

No network interface is added. Nexus binds the host's interface inventory
at commissioning. A veth made activation refuse the node
(`inventory_binding` missing, `health_not_established`), and while it was
being created the observation watch withdrew the gateway observation. Both
recovered after the veth was removed and the node was rebooted.

Nexus (the field console) reads Edge's own decision record, the redirect
rules that are in force, and the decoy's records. It shows them and changes
nothing.

Install: copy the files as `edge-decoy-setup.sh` expects
(`/opt/azazel-edge-decoy`, `/etc/azazel-edge-decoy`, units and sockets in
`/etc/systemd/system`). Write `/etc/azazel-edge/protected-flows.yaml` from the
example (root 0600, with the operator's address as `management`). Then enable
the units. `netroles.py` accepts 12222/18080 on the WAN only for NATed
(redirected) flows.

The Edge 0.2.0 source is not in the local repositories. The behaviour here
was confirmed against the binary: a dry run, then a live run with a test
source. It was not checked against the source.
