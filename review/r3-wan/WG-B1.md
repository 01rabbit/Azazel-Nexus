# WG-B1 — offline startup replay

Review branch only. No live installer or access to pilot media. C′ remains unchanged.
See Actions 50702311444 (original pre-READY exit without traceback),
50705796795 (12 successful boots) and 50706749784 (injected delay plus contention).
Both serial boots with unmodified nft timed out in the initial nft -f - at 2s.
Do not attribute the historical exit uniquely from an identical service status.

The guest uses synthetic roles and rules. The delayed profile wraps nft only
inside its image. The first stdin transaction sleeps 2.4 seconds and execs
the real binary. A one-shot marker in disposable guest memory prevents
affecting subsequent recovery. Each QEMU invocation has a fresh snapshot,
no NIC and no host block device. Combined and serial add bounded CPU load
and console forwarding without replacing nft. Control, pressure and single
retain default logging. Each profile requires four normal starts, effective
SSH dependencies, bridge membership checks, the legacy enforcer held,
the original SSH and guard-loss probes, and a separate invalid policy boot
with exposure blocked. Count boot markers per attempt, never traceback lines.

Startup permits up to 8 seconds each for the atomic install and the static
readback. The service manager still caps startup at 30 seconds. No mutation
retry on ambiguous completion. Empty output, rejected roles, malformed rules,
timeout or a newly invalid bridge before READY must leave dependencies blocked.
A timeout can occur after kernel commit, so do not infer rollback from failure.
Runtime calls remain at 2 seconds with unchanged watchdog and drift handling.
A failed guard after the deliberate static flush in the positive test is expected.
The diagnostic phase and elapsed time distinguish boot problems from this probe.

Passing here does not qualify the signed release or authorize migration.
A product change requires a new reviewed build and signature before deployment.

WG-B2: only before READY, allow up to one second per bridge sample for
missing brif. Never accept an observed bridge disappearing, or retry a
rejected member. WG-B3: require both an install error and nft syntax
diagnostic from the failed unit journal before accepting a broken boot.
