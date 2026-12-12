# Commissioning storage at boot (#242)

Owner: [#242](https://github.com/01rabbit/Azazel-Nexus/issues/242) (blocks P6 of
[#206](https://github.com/01rabbit/Azazel-Nexus/issues/206)).
Status: **accepted**. The owner approved the original P1 design in
[#245](https://github.com/01rabbit/Azazel-Nexus/pull/245). Its
[VM rehearsal](hil-runbooks/activation-rehearsal.md#01-run-of-2026-10-23-mechanics-only)
confirmed the passphrase boot mechanics. The owner selected TPM2 measured
boot for first light. [§6](#6-debian-13-measured-boot-for-first-light) gives
the procedure and HG-08 checks. Hardware acceptance is pending.

## 1. Problem

The [observe-baseline activation pass](activation-observe-baseline.md) needs
the signed full proposal (`commissioning-proposal.expected.json`,
`commissioning-proposal.json`, `commissioning-proposal.sig`) at
`/etc/azazel/commissioning`. The original installer left the operator to open
the volume manually, so the boot pass could run before the evidence was
mounted.

The production pass requires a dedicated LUKS-backed mount. A locked or
failed volume leaves its backing directory visible and the pass refuses
with `lease=None`, including on an encrypted root.

## 2. What the check needs

The verifier needs the full signed payload, not a digest of it: the Ed25519
signature is over the whole payload, the payload is rebuilt canonically from
the retained inventory, and the retained inventory is compared field by field
with the current hardware. The payload holds raw identity (board serial,
storage serials, permanent MACs), which
[inventory confidentiality](inventory-confidentiality.md) §3 allows only in the
encrypted commissioning record. The binding key
(`/var/lib/azazel/secrets/commissioning.key`) is also read.

## 3. Options

| option | idea | verdict |
| --- | --- | --- |
| 1 | TPM2-bound unlock (`systemd-cryptenroll --tpm2-device`, crypttab `tpm2-device=auto,nofail`) | sound; needs a hardware gate (proposed HG-08); phase 2 |
| 2a | keep a full copy of the proposal outside LUKS | contradicts inventory confidentiality §3; rejected |
| 2b | keep only digest, signature and an HMAC seal | cannot satisfy the verifier; would be a persistent "verified" record and new local authority; rejected |
| 2c | TPM-sealed systemd credentials (`LoadCredentialEncrypted=`) | a decrypt failure stops the controller before its remask and ledger record; inferior to 1 |
| 3 | operator unlocks, then reruns the controller | dependents already settled this boot; units would need manual starts; never a steady state; rejected |
| 4 | crypttab entry **without a key file**, passphrase typed at boot (console, or `systemd-tty-ask-password-agent` over SSH), `nofail,timeout=` | nothing stored; untyped → boot continues locked and the pass refuses; **recommended phase 1** |

Phase 2 keeps the LUKS passphrase slot for operator recovery. The normal
boot uses the TPM enrollment and has no interactive unlock prompt.

## 4. Original P0/P1 design

- **Ordering.** The controller unit gains `After=etc-azazel-commissioning.mount`
  (and the secrets mount, §5 Q3). Only `After=`: a `Requires=`,
  `BindsTo=` or `RequiresMountsFor=` on storage would stop the controller from
  running when the storage fails, and its preflight remask is what narrows.
  `After=` on a mount that does not exist is a no-op. While a mount job is
  pending the controller waits for it, up to the device timeout below.
- **crypttab / fstab** (documented, installed by the operator, never with a key
  file): `azn-commissioning <device> none nofail,timeout=<T>` and
  `/dev/mapper/azn-commissioning /etc/azazel/commissioning ext4
  nodev,nosuid,noexec,nofail,x-systemd.device-timeout=<T> 0 0`. The device
  timeout matches the crypttab `timeout=`; otherwise the mount job waits for
  the mapped device only for the default start timeout (90 s) and may fail
  before the prompt ends and not be retried after a later unlock. That an
  untyped passphrase leaves the volume locked and the boot continuing after
  `<T>` was seen in the P1 VM rehearsal (2026-10-23, `<T>` = 300 s: `Timer
  expired`, the mount `Dependency failed`, the controller ran and granted
  nothing). Key files and `systemd-creds` with the host key
  are forbidden.
- **Diagnostic only.** The pass may record a fixed label
  `commissioning_storage: luks_backed | not_luks_backed` in its observed inputs;
  it never feeds the decision and carries no device or path.
  **Implemented (#262):** `_collect_input_status` in
  `runtime/src/azazel_nexus_runtime/activated.py` reads
  `hil_preflight.luks_backing` (the three-valued form of `luks_backed`, which
  the refusal paths keep unchanged) for `/etc/azazel/commissioning` after the
  decision and records it in `activation.inputs_incomplete`. When it cannot
  tell (the path or `/sys/dev/block` unreadable, an anonymous device such as a
  btrfs subvolume) or the reader raises, no label is recorded rather than a
  guess or a third value.

### Original delivery phases

| phase | content |
| --- | --- |
| P0 | `hardening.py` `After=` lines + generated unit + tests (no `Requires=`/`Wants=`/`BindsTo=`/`RequiresMountsFor=` on storage); optional diagnostic label; docs (this file, commissioning rehearsal §3, debian-live-install layout) |
| P1 | VM rehearsal (never evidence): locked boot times out → refusal recorded, nothing starts; unlocked boot → grant → reboot → unlock → units start (unblocks #206 P6); procedure: [activation rehearsal](hil-runbooks/activation-rehearsal.md) |
| P2 | hardware, owner-gated (HG-08): TPM2 enrolment with passphrase fallback; positive boot auto-unlocks; Secure Boot toggled, other boot media and a PCR change each leave it locked and the pass refusing |

## 5. Owner decisions

The 2026-10-21 defaults are recorded here for the P1 rehearsal. The later
first-light TPM2 decision and PCR policy are in [§6](#6-debian-13-measured-boot-for-first-light).

1. Production unlock factor? **[passphrase at boot until HG-08 passes, then
   TPM2 with the passphrase as fallback; TPM2 + PIN only where whole-device
   theft is in scope]**
2. PCR policy? **[PCR 7 + 4, re-enrolling after boot-loader updates through the
   fallback]**
3. Does `/var/lib/azazel/secrets` share the commissioning LUKS device?
   **[yes, a second mount on the same device; the controller is ordered after
   both mounts]**
4. Prompt timeout `T`? **[300 s, then continue locked; the controller and its
   dependents wait this long]**
5. LVM on LUKS? **[not supported; the volume must be plain LUKS, as
   `luks_backed` checks the immediate device]**
6. The raw-identity copy in `/etc/azazel/mio-profile/`? **[removed by
   [#244](https://github.com/01rabbit/Azazel-Nexus/issues/244): only the
   reviewed signature is published there and entryd loads the proposal from
   this volume; never a source for the activation pass]**
7. Gate bookkeeping? **[new HG-08 in [hardware gates](hardware-gates.md),
   hardware-unverified]**
8. A vTPM on the VM? **[not needed for P1; a swtpm run is a mechanics
   rehearsal only]**

Verified on the VM in P1 (2026-10-23, mechanics only): systemd 257 sets up a
loop device for a regular-file crypttab source by itself
(`RequiresMountsFor=` the image, `Wants=`/`After=` `modprobe@loop.service`),
and with `nofail` the cryptsetup unit is only `WantedBy=cryptsetup.target`
and the mount has no `RequiredBy=`; the explicit `After=` on the mount makes
the design independent of the latter.

## 6. Debian 13 measured boot for first light

The owner selected TPM2 measured boot for the pilot. Use the installed Debian
13 UEFI Secure Boot chain (firmware → Debian shim → Debian GRUB → Debian
kernel and initrd). No extra Nexus service performs the unlock. Debian
`systemd-cryptsetup` opens the dedicated LUKS2 volume, systemd mounts it, and
the existing `azazel-activated.service` waits for the mount job to settle
before its ordinary observe-baseline pass. The pass still verifies the signed
commissioning evidence and current inventory against the activation approval.

### 6.1 Check what the installed boot chain measures

Run these checks on the approved installation in the isolated pilot area,
before enrolling any key. Install `cryptsetup-bin`, `systemd-cryptsetup`,
`tpm2-tools` and `mokutil` from the approved Debian package source. Check
that Secure Boot is enabled and that Debian's cryptsetup and TPM tools can
see the TPM:

```sh
mokutil --sb-state
sudo systemd-cryptenroll --tpm2-device=list
sudo tpm2_pcrread sha256:4,7,8,9
sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements
```

This policy uses SHA-256 PCR 4 for EFI executable measurements, PCR 7 for the
Secure Boot policy, PCR 8 for GRUB commands including kernel arguments, and
PCR 9 for files GRUB reads during boot, including the kernel and initrd. PCR
4 and 7 alone do not cover the GRUB-loaded initrd. In the event log identify
the kernel and initrd entries in PCR 9 and the kernel command in PCR 8.
Compare all four PCRs across two boots of the same approved boot entry. Stop
if measurements are missing, the expected values are unstable, or the boot
chain differs. Do not replace the PCR policy with a weaker policy to get an
unlock. Keep the raw event log, TPM identifiers and storage identifiers off
shared evidence.

PCR binding covers the measured boot inputs of this chain. It does not
verify the entire root filesystem or replace Secure Boot and the normal
commissioning signature, inventory and approval checks. Keep the Debian
installation protected on encrypted storage.

### 6.2 Enroll and install the mount entries

After `packaging/install.sh`, prepare a dedicated physical LUKS2 volume with
an operator-held passphrase and an ext4 filesystem.
[The commissioning storage procedure](hil-runbooks/commissioning-rehearsal.md#3-storage-the-commissioning-tools-require)
shows the same LUKS2 and filesystem setup using a lab-only loop file; on the
pilot use the operator-confirmed spare partition. Reuse the existing volume
if commissioning has already started. Do not format a volume containing
evidence. Set the mounted directory to `root:azcommission` mode `0750`.
Keep the binding key root-only on encrypted storage. If the secrets directory
is on the same LUKS2 volume, use a mode `0700` root-only subdirectory and
bind-mount it at `/var/lib/azazel/secrets` after the primary mount.

Set `device` in the operator's shell to the verified
`/dev/disk/by-uuid/<commissioning-LUKS-UUID>` path. Check the original
passphrase independently of TPM and enroll the approved boot measurements:

```sh
sudo cryptsetup isLuks --type luks2 "$device"
sudo cryptsetup open --type luks2 --test-passphrase --disable-external-tokens "$device"
sudo systemd-cryptenroll "$device" --tpm2-device=auto \
  --tpm2-pcrs=4:sha256+7:sha256+8:sha256+9:sha256
```

Use a local trusted console for the passphrase. Keep the original passphrase
slot. Do not place a passphrase or volume key in a file, argument,
environment variable, generated configuration, or transcript. The LUKS2
header holds the TPM-sealed enrollment. Inspect `cryptsetup luksDump
--dump-json-metadata "$device"` privately. Before enabling automatic unlock,
verify there is exactly one `systemd-tpm2` token and that its PCR list is
`[4,7,8,9]` in the `sha256` bank. If earlier TPM2 enrollments are present,
use the approved replacement procedure in §6.3 after verifying the
passphrase slot. Resolve any unrelated automatic-unlock token before
continuing. Keep a recovery backup of the commissioning volume under the
operator's control.

Add one entry per path as root, replacing the UUID placeholder with the
commissioning **LUKS header** UUID. The installer does not edit these host
files.

```text
# /etc/crypttab
azn-commissioning UUID=<commissioning-LUKS-UUID> none luks,tpm2-device=auto,headless=yes,password-cache=no,nofail,token-timeout=20s
```

```text
# /etc/fstab
/dev/mapper/azn-commissioning /etc/azazel/commissioning ext4 nodev,nosuid,noexec,nofail,x-systemd.device-timeout=300s,x-systemd.mount-timeout=30s 0 0
```

For the same-volume secrets layout, create `secrets` **inside the mounted
volume** before storing the binding key there. Add this second mount and
apply the existing [commissioning key initialization](core-reserve-measurement.md#commissioning-key-initialization-root-only)
procedure through its final mount path. Keep the underlying mountpoints
free of evidence and keys.

```text
# /etc/fstab (same-volume secrets layout)
/etc/azazel/commissioning/secrets /var/lib/azazel/secrets none bind,nodev,nosuid,noexec,nofail,x-systemd.requires=/etc/azazel/commissioning,x-systemd.mount-timeout=30s 0 0
```

With `none` in crypttab, systemd can still look for files named
`azn-commissioning.key` in `/etc/cryptsetup-keys.d/` and
`/run/cryptsetup-keys.d/`. Verify both paths are absent, including symlinks.
Keep this mapping out of the initrd and use no key slot that can open it
without the enrolled TPM state or the operator's recovery passphrase.
The `headless=yes,password-cache=no` settings prevent a boot prompt or a
cached passphrase from substituting for a TPM refusal.

Run `sudo systemctl daemon-reload` and check the generated
`systemd-cryptsetup@azn\\x2dcommissioning.service` and
`etc-azazel-commissioning.mount` (provide the unit names in single quotes to
`systemctl cat`). The mount is wanted through normal boot and `nofail`
keeps its failure from blocking activation. Use `findmnt --mountpoint`
before commissioning writes its protected files. A later refusal of the
dedicated mount also refuses the production evidence read, even if the
underlying Debian root is itself encrypted.

#### Device timeout and the measured unlock

`x-systemd.device-timeout=` bounds how long the mount waits for the TPM
unlock. When the unlock is slower, the mount fails, the activation pass
finds no commissioning record and withholds every unit. A 60 s timeout did
this on the pilot, whose unlock took 51–60 s
([ADR-0025](adr/0025-granted-units-start-after-withholding-boot.md)).

The minimum is the longest unlock measured on this machine times two,
rounded up to a second; until three boots are measured it is 300 s.
`install.sh` refuses to install, and the activation health check
`commissioning_mount_timeout` fails (the pass grants nothing), while the
configured timeout is below it. Without the option systemd waits 90 s,
which counts as the configured value. A host with no fstab line for
`/etc/azazel/commissioning` has nothing to check.

Measure on three commissioning boots where the TPM unlocked the volume with
no passphrase typed. After each boot, from the reviewed checkout or the
extracted offline bundle:

```sh
sudo python3 -IS tools/commissioning_mount_timeout.py record
sudo python3 -IS tools/commissioning_mount_timeout.py check /
```

`record` reads two monotonic timestamps from systemd (the start of the
system manager and the moment `/dev/mapper/azn-commissioning` became
active) and appends their difference, with the boot id, to
`/etc/azazel/commissioning/unlock-time.json` (`azazel-commissioning-unlock/v1`,
root `0644`, inside the volume). It refuses when the volume is not mounted,
the device is not active this boot, or this boot was already measured. A
typed passphrase makes the measurement longer, never shorter. `check`
prints the configured timeout, the minimum and what it was derived from.

The health check reads the record on every pass, because an unlock can slow
later (firmware, TPM state). Re-measure after a firmware or TPM change by
adding boots: the longest recorded unlock always counts. A locked boot
shows the empty mount point, so the 300 s minimum applies to it.

### 6.3 Recovery and authorized updates

If the selected boot fails to unlock, keep it locked while investigating.
Check the cryptsetup unit and mount, and read the activation result. For an
unrecognized change, power down and inspect offline or boot an independently
verified, operator-approved installation. Never enter the recovery passphrase
into an unverified boot. Keep the isolate-and-recover procedure separate from
ordinary boot.

For an authorized kernel, initrd, GRUB, shim, firmware or Secure Boot policy
update, first confirm the recovery passphrase and keep access to the previous
approved boot entry. After updating, boot the reviewed new entry. Compare its
measurements to the independently checked update and follow §6.1 before
enrolling them. It is expected that a changed policy will leave the
commissioning volume locked until the operator re-enrolls it. If the new boot
cannot be verified, select the known-good entry or recover offline.
The operator steps for fwupd-applied firmware and Secure Boot database
updates, and the prevention options, are in
[operations](operations.md#firmware-and-secure-boot-updates-on-a-tpm-bound-node).

Once the activation pass has finished with zero grants on a locked boot, the
operator may use the local trusted console to unlock for inspection or
recover signed inputs. This does not grant units for that boot. For access to
the files, use the operator-verified commissioning device and prompt:

```sh
sudo cryptsetup open --type luks2 --disable-external-tokens "$device" azn-commissioning
sudo systemctl start etc-azazel-commissioning.mount
```

If the secrets directory is configured as a bind mount, start
`var-lib-azazel-secrets.mount` after mounting the volume when recovery
requires its binding key.

On the approved updated boot, replace only TPM2 enrollments. The combined
enroll-and-wipe command installs the new enrollment before removing old TPM2
slots. It retains the passphrase slot.

```sh
sudo systemd-cryptenroll "$device" --tpm2-device=auto \
  --tpm2-pcrs=4:sha256+7:sha256+8:sha256+9:sha256 --wipe-slot=tpm2
```

Leave the activation service and governed units alone during recovery. Reboot
normally and confirm the TPM auto-unlock and a fresh activation pass. If
TPM2 is missing, disabled or replaced, keep automatic activation withheld
until it is restored and the approved state can be enrolled. The passphrase
still permits authorized access to the evidence for recovery.

### 6.4 HG-08 acceptance

Run distinct boots on the isolated target with the expected result recorded
before each boot. In a refusal case which reaches Debian, wait for the
mount result and confirm that the controller completes after the failed
storage job. Confirm that the activation ledger records the refusal where
the pass runs, no grants are published, and governed units remain stopped.
Do not enter the recovery passphrase until that check is complete.

| Case | Expected result |
| --- | --- |
| Approved boot with signed evidence and the other activation requirements satisfied | TPM unlocks without input, the dedicated mount appears before the pass, `authenticated_commissioning` and `inventory_binding` verify, and the pass grants only the approved units. |
| Another Debian-signed kernel or a changed initrd in a separate controlled boot entry | The altered boot has a different collected measurement and no TPM unlock. An unauthorized kernel which Secure Boot itself refuses may stop before activation. Exercise the changed kernel that still boots to distinguish the PCR check. |
| Changed kernel command or Secure Boot policy, or other boot media | The protected volume does not auto-unlock under that changed boot. If the installed OS does not run, verify refusal of the token from the alternate trusted test environment. |
| TPM missing or disabled | No auto-unlock, boot proceeds after the bounded storage wait, and activation refuses. |
| Mapping opened but the commissioning mount fails | The controller is not held back by a strong storage dependency. It refuses even when the directory on the underlying root is LUKS-backed. |
| Mounted volume holds a missing or corrupted proposal or signature | Mount succeeds. Authenticated commissioning and activation fail closed. Preserve the original encrypted evidence; use a disposable encrypted copy to exercise this case. |
| Operator recovery and approved update | A trusted manual recovery opens the volume without granting units on the refused boot. Re-enrollment is explicit. Only a subsequent approved boot auto-unlocks and proceeds through the normal activation checks. |

Record the Debian, systemd and firmware versions, case, mount result,
activation producer outcomes, granted unit count and ledger reference. Use
VM cases for mechanics only. HG-08 requires a record from the real pilot
and remains hardware-unverified until that record exists.
