# OS management guard controller (#653)

Review code only. No boot hook, daemon, remote input, installer changes or
new capabilities. Never import this into the Nexus UI or Edge. Only an OS
owner may call it. Use a disposable network namespace for integration tests.

## Deployment contract

Keep ingress and listeners isolated until successful readback. Require one
exclusive OS writer, bounded callbacks, an independently verified bridge,
complete management inventory and a fresh approved epoch. Reject unsupported
interfaces before deployment. Derive both reference hashes in a separate
clean namespace on the same nft version from independently reviewed renderings
using Nft.fingerprint (numeric stateless terse table output). Never learn a
trusted hash from the deployment target. Verify set definitions and absence
of any exceptions in the reference renderings.

Guard.deploy creates the hold exclusively. For controlled restarts provide a
previous_hash equal to the reviewed HOLD hash only after verified withdrawal.
Never take over a live WEB table. After a crash keep ingress externally isolated
until an authorized OS owner restores and verifies HOLD. Generate the WEB
reference with epoch_policy(wan, management, epoch) for a unique, never
reused epoch. A non-hooked chain binds each lease batch to that epoch.
An obsolete writer cannot publish into a successor's table. Its failure
recovery can still force HOLD, so external single-writer exclusion is required.
The recovery transaction ensures the reserved table exists before replacement.
Deletion still opens a gap until detected. Prevent unauthorized deletion and
use independent isolation on loss of the OS writer.
Replacement deletes and recreates only the reserved table in one transaction.
The second transaction installs empty Web sets. Any error blocks exposure.
Failure to confirm rollback requires external isolation. Never assume a failed
transaction installed a block. Keep the OS guard in place across Edge shutdown.

## Publisher contract

The verifier is trusted OS code. It must independently authenticate the
current epoch, monotonically increasing serial, real owned redirects,
approved scopes, local listener isolation, bridge roles, observation and
earliest validity deadline across all evidence in CLOCK_BOOTTIME nanoseconds.
Never deserialize an Edge request into Snapshot. No authority is inferred
from conntrack marks or DNAT. Require a fresh epoch across process restarts.
The controller enforces ordering within one instance only.

Reconcile complete snapshots more often than every 500 ms. The transaction
flushes only the dedicated Web sets then inserts eligible entries. Each
expires after 500 ms even on writer loss. Require more than 750 ms of
remaining validity including a 250 ms transaction budget. A new snapshot
with an omitted flow revokes it. Before removing any redirect, either commit
a snapshot without that flow under the same external serialization barrier
or call withdraw to restore hold and terminate the epoch. On exceptions,
stop teardown and isolate externally until withdrawal is confirmed.

Kernel timeout granularity, process stalls, concurrent OS changes and suspend
can invalidate timing assumptions. An overrun cannot undo prior packets.
Prevent suspend during authorization or withdraw first. Require independent
continuous enforcement and a trusted bounded OS verifier before rollout.
This PR supplies the controller and nft backend, not that verifier or boot
integration. Do not deploy it on the pilot.
