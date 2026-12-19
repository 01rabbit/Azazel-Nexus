# OS input guard review (#653)

Offline renderer only. No installer, service hook or rule writer. The OS must own
the table independently of Edge lifecycle, grants, leases and cleanup. Load
atomically before network exposure and listeners, preserve across reloads and
verify effective rules before admitting services. Never flush unrelated tables.
Missing guard or unverifiable topology must block rollout.

Scope is local IPv4/IPv6 TCP input. Only loopback and the verified protected
bridge pass to later policy without this restriction. All other interfaces,
including new or renamed ones, pass only established reply traffic. Original
direction established sessions, untracked traffic, direct listeners and DNAT
to management are covered by the final TCP drop. Forwarding is out of scope.

This conservative stage also blocks redirected Web traffic. No mark, DNAT bit
or port alone proves lease ownership. The independent Web check in the review
matrix is still required before designing an exception. No SSH diversion.

Deployment blockers include independent verification of bridge identity and
membership throughout its lifetime (names alone cannot prove trust), inventory
of other management paths including tunnels, boot and reload ordering, and
isolated packet tests including protected management continuity, replies,
IPv6, interface drift and Edge removal. A WAN enslaved to br0 invalidates
the premise. Do not deploy this candidate.
