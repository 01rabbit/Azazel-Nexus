# VM rehearsal (never evidence)

## 概要（日本語）

VM やコンテナで試せるのは**手順の仕組みだけ**である。その出力は HIL の証跡に
ならず、登録済みの鍵で証明せず、DUT に持ち込まない。ほかのランブックが
「VM リハーサル」と書くときの約束事をここにまとめる。以前は M.I.O. admission
ランブックの §17 にあったが、そのランブックはローカルモデル経路とともに撤去した
（[ADR-0016](../adr/0016-remove-local-model-path.md)）。

Status: **procedure; nothing here has run on target hardware**.

A VM may rehearse **mechanics only**. Its outputs are never HIL evidence, never
attested with an enrolled key, never copied to a DUT and never attached to a
pull request as evidence. Use throwaway keys generated on the VM and destroy
them; never enroll them on a DUT. Label everything `rehearsal`.

## What may be rehearsed

- `az-core-reserve-probe` refusing (missing subsystems, or
  `refused: RESERVE_VIRTUALIZATION_OBSERVED`).
- `tools.hil_evidence` bundle, lint, sign and verify with throwaway keys and
  dummy payloads.
- The activation, commissioning and integration-loop rehearsals
  ([activation](activation-rehearsal.md),
  [commissioning](commissioning-rehearsal.md),
  [integration loop](integration-loop-rehearsal.md)).

The same mechanics can be rehearsed without a VM in a privileged Debian trixie
container running systemd as PID 1 (aarch64 on Apple Silicon).

On Apple Silicon an x86_64 (amd64) container can run under Rosetta, but
`MemoryDenyWriteExecute=yes` must be dropped there (Rosetta needs executable
heap mappings; the Python daemons fail with it), and seccomp filters are not
enforced under Rosetta, so such a run says nothing about `SystemCallFilter`
compatibility on x86_64. Sandbox compatibility belongs on the DUT (or a native
x86_64 VM for mechanics). Keep systemd from mounting `binfmt_misc` inside the
container, or the host loses the Rosetta registration. `azazel-auditd` and
`azazel-commissiond` cannot be started by hand in a rehearsal
(`BindsTo=azazel-activated`); use a transient unit with the same `ExecStart`
and properties to exercise them.

## Units started by hand

Units started by hand for a rehearsal (`systemctl unmask`,
`--job-mode=ignore-requirements`) must be stopped and cleared before the next
activation pass: `systemctl stop azazel-mio-entryd azazel-knowledge-lited`,
`systemctl reset-failed`, then re-mask. Otherwise azazel-activated's normal
pass cannot confirm them stopped and ends with `RollbackFailed` (masking does
not stop a running process; a `failed` unit also counts as unconfirmed).

Every governed unit except auditd and commissiond (the loop units and
`azazel-watchdog`) also starts only with this boot's grant marker
`/run/azazel-activation/granted/<unit>` (#206 §5): a rehearsal creates it by
hand (root `0644` in a root `0755` directory), records that it did, and the
next activation pass removes it before deciding anything.

## A selection left from an earlier boot

A supporting-bootstrap selection left from an earlier rehearsal is bound to the
boot it was made in. On a later boot every activation pass then fails closed,
granting nothing, and the journal names the chain, for example
`ApprovalRefused: optional protected bootstrap selection refused <- protected bootstrap
selection refused <- bootstrap selection binding differs`. This is the
documented refusal, not a fault of the rehearsal; renewal of a stale selection
is not implemented, so do not delete `/etc/azazel/bootstrap/selection.json` by
hand on a node whose state matters (a disposable rehearsal VM may be reset
from its backup).

## What the operator path shows

Rehearsing the operator path (entryd `mio.advise`) shows the
`deterministic handoff` for every frame: this build has no AI provider
(ADR-0016). That is the documented behaviour (see
[M.I.O. runtime](../mio-runtime.md#what-an-operator-receives-today)), not a
rehearsal failure.

A VM that happens to report no virtualization signal is still a VM:
`virtualization_not_observed` is a negative filter, not proof of hardware.
