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
   azazel-decoy-relay      the only listener on 12222/18080; drops the gateway's
                           own probes; passes the flow into the decoy namespace with
                           a PROXY v1 line (attacker address, original port)
   azdecoy (netns)         veth 10.255.0.1/30 ↔ 10.255.0.2/30, no default route,
                           tc netem rate 64 kbit/s, delay 250±80 ms both ways;
                           table inet azazel_decoy drops anything the decoy starts
   azazel-lure-decoy       tools/lure in that namespace: fake OpenSSH banner on 22,
                           fake router login on 80; records, never relays
   azazel-decoy-evidence   every minute: writes Edge's decoy separation evidence
                           only after checking the namespace, the relay and the
                           decoy; withdraws it otherwise (Edge then refuses)
```

Nexus (the field console) reads Edge's own decision record, the redirect
rules that are in force, and the decoy's records. It shows them and changes
nothing.

Install: copy the files as `edge-decoy-setup.sh` expects
(`/opt/azazel-edge-decoy`, `/etc/azazel-edge-decoy`, units in
`/etc/systemd/system`). Write `/etc/azazel-edge/protected-flows.yaml` from the
example (root 0600, with the operator's address as `management`). Then enable
the units. `netroles.py` accepts 12222/18080 on the WAN only for NATed
(redirected) flows.

The Edge 0.2.0 source is not in the local repositories. The behaviour here
was confirmed against the binary: a dry run, then a live run with a test
source. It was not checked against the source.
