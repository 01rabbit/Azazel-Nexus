# ADR-0017: Withdraw Nexus observation on commissioned interface loss

Status: accepted for first light, 2026-12-03.

A signed Debian VM booted the observe-only loop with two commissioned
interfaces. Hot removal of the observation interface made the signed hardware
review refuse. Over the following 20 seconds the old per-boot markers remained
and the Edge, intake, explainer and loop-audit processes did not restart. Status
still showed the package ready and the loop running. The test did not send
new inputs after detach. A separate cold boot with a replacement identity
refused the signed inventory and granted nothing. First light §5 calls for the
affected observation role to be withheld and shown as `COMMISSIONING_REQUIRED`.

## Decision

The existing controller completes the ordinary signed pass as before. For a
granted Edge unit, it also verifies the dependent watcher unit and writes a
fixed root-private runtime credential derived from the same verified proposal.
The credential covers only explicitly assigned observation selectors through
Fabric's composite selector and its uniquely matched identity. The watcher
checks both tags so a new match on a previously unspecified selector field
still withdraws on ambiguity. The credential carries the current boot and the identity
of the just-written Edge grant marker. Its identity tags use a new random
HMAC key for that boot handoff. No raw selector or persistent commissioning
secret is copied into runtime storage. The ephemeral key is private to the
controller and the watcher through a fixed systemd credential. The signed
record, generations and approval records keep their existing formats.

A dedicated `azobserve` service follows the authorized interfaces using
read-only route netlink and the existing inventory projection. It acquires no
Linux capability, systemd operation authority, or internet address family. The
service is a dependent prerequisite of Edge, ordered after the ordinary
controller and before Edge. Edge keeps its fixed package executable. Its
vendor and loaded unit definition must include the new dependency. The
watcher is outside the activation policy grant set and has no independent
installation target. The controller stays the only root service, and this path
does not add a stop method.

The watcher requires exactly one current match for each authorized observation
identity and the same link instances throughout the observation epoch. An
empty assignment cannot open observation. It subscribes before the first
inventory check and reconciles fresh snapshots and queued link events before
renewal. A matching link deletion, mismatch, ambiguity, incomplete result,
or loss of event continuity closes the epoch. The watcher never reopens it
in that kernel boot. It records a boot-local attempt before reading the
credential, so a crash or same-boot restart cannot hide a lost event or
authorize a replacement. Reappearance under the same name, path, or exact
identity does not reopen the epoch. Boot-local state and the new credential
must agree with a live controller grant for the next ordinary admission.

Edge is bound to the watcher's lifetime through systemd `BindsTo=` and
`After=`. The watcher exits on loss, and systemd then stops only its bound
consumer. The watcher has a 30-second startup budget for the installed
entrypoint checks and first observation. Edge waits for READY. After READY
a three-second systemd watchdog bounds the effect of a stalled monitor. Legacy unit
grant markers remain evidence of the boot decision. They are not live
observation permission. Intake independently requires a fresh positive
projection for new observations and checks that queued input remains under
the same live observation epoch before processing it. Intake without a live
Edge grant and observation epoch withholds new observations. Existing retained
records and read-only historical explanation remain readable.

The protected snapshot is a separate, versioned contract. On loss it reports
only the observation outcome and a fixed reason. A positive snapshot must
match the current boot, grant marker and live watcher instance, and it
expires within two seconds. The watcher holds a POSIX write lock on its
protected boot-local attempt file while alive. Read-only consumers can verify
the lock without changing their process-visibility restrictions. During
renewal a separate range refuses readers until the checked timestamp is
published and the previous freshness deadline is confirmed. CLI and UI may show the current role state
independently of Edge's installed package and underlying service liveness.
They never expose a link name, address, slot, selector, runtime key or tag.
The watcher emits a fixed local journal outcome on withdrawal. Intake records
classified refusals and its bounded counters through its existing surface.
Neither service receives broader append or operator-socket permissions.

## Boundary and acceptance

This decision governs the Nexus observe-only consumer and intake. Upstream
Suricata remains an external producer. Edge remains the only decision and
enforcement authority. A renamed link or a different NIC in the same slot
cannot acquire a role through an old startup marker. ADR-0013's removal of
periodic privileged rechecks and general stop authority still applies.

Use a signed, current package and generation for the VM acceptance run.
Prove an ordinary observation succeeds before removal, then record link loss,
Edge and intake behavior on loss, status and audit evidence, and the outcome
of attaching the same or a different NIC. Exercise a bounded rapid removal
and reattach and a monitor failure separately. Restart and reboot results
have different meanings. This VM record cannot close the physical pilot's
dock and NIC checks.
