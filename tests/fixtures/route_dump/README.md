# Recorded route-netlink dumps and `ip -j` output

Raw `RTM_GETRULE` and `RTM_GETROUTE` dumps (`*.bin`, sequence numbers 1 and
2) and, taken in the same network namespace a moment later,
`ip -j -4 rule show`, `ip -j -4 route show table main` and the link names
(`netlink.read_links`).

`tests/unit/test_noc_observe.py` parses `full-routes.bin` to show that the
read-only NOC observer reads what a Linux kernel actually emits. The files
were recorded for the Deception Lite exposure checks (removed on 2026-12-02;
the code is on the `archive/pre-first-light` branch) as root in a fresh
network namespace of a privileged test container (Debian 13, iproute2 6.15,
kernel 6.8 of a Colima VM), on dummy links `lan0` and `eth9`; addresses are
documentation ranges and the former decoy range only.

* `k1-*`: a pair of policy rules on two ingress links, in both forms
  (`ip rule add` on `lan0`; networkd's `table main` and `protocol static` on
  `eth9`).
* `full-*`: the same plus selector-bearing rules and routes of every kind
  (connected, gateway, multipath, IPv6 `via`, blackhole, unreachable, throw,
  local), a route of another table, and a nexthop-object route.

This is a container recording, not hardware evidence.
