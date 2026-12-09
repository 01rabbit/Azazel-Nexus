# ADR-0018 · Signed gateway observation

Proposed for first light in [Nexus #511](https://github.com/01rabbit/Azazel-Nexus/issues/511). This decision adds gateway transit observation to the passive withdrawal contract in [ADR-0017](0017-live-observation-withdrawal.md).

## Decision

The operator signs distinct WAN, protected Ethernet and protected AP selectors, the protected bridge capture scope, protected LAN administration and local console recovery. Gateway fields belong to the Nexus commissioning proposal. Fabric continues to supply the shared hardware selectors and interface roles. A valid earlier passive proposal remains usable for passive observation.

The activation generation binds the selected scope to the installed Edge release, archive and extracted components. Gateway capture requires the authenticated gateway capability. The controller issues separate, boot-bound tickets for the gateway and any commissioned passive sensor. Each watcher monitors the identities covered by its ticket. The gateway watcher confirms the WAN is outside the bridge, checks its two protected members and AP mode, and publishes a fresh acquisition epoch after resolving the live interfaces.

The gateway source runs as a dedicated Edge account with `CAP_NET_RAW` and an `AF_PACKET` socket for the commissioned bridge. The source has no `CAP_NET_ADMIN`. Its sandbox denies internet address families. The source starts Suricata, checks the bound interface and fresh output file, and holds a lock proving its lifetime. The Edge consumer reads that file and sends the acquisition epoch over the local intake socket. Intake checks the peer identity, gateway epoch and live source proof on receipt and before queued events enter the pipeline.

A lost or replaced required device or a changed bridge withdraws the affected observation scope. Restoring the cable does not reopen that boot's withdrawn scope. The console provides a recovery path independently of capture. Network provisioning belongs to the explicit Debian gateway setup. An observation grant carries no authority to alter the firewall or apply an incident response.

## Acceptance

Record the signed path, grant, acquisition and persistent incident from one trial. Exercise protected Ethernet and AP traffic, rejection of WAN management traffic, source loss, rapid reconnect and recovery. Record HG-03 and SO-10 for a selected passive sensor, or record the reason those checks do not apply. Keep the gateway path and each selected passive path independently accountable. [Operator procedure and acceptance table](../hil-runbooks/gateway-transit.md)
