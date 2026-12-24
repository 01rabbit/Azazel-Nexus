# Offline acquisition media rehearsal • review only

No authorization for attaching, unmounting, erasing, deploying or booting real media.
media_lab.sh takes no arguments and is exclusively for ephemeral GitHub-hosted runners.
Never adapt its fixture sizes, fixed test secrets, loop device or paths to hardware.

## MP-7 environment and custody

Selected target is full UTM on macOS with QEMU backend, xHCI USB device sharing,
Ubuntu Server 24.04 LTS minimal ARM64, virtio system disk.
Stage verified distribution and packages before isolation. Match the tested e2fsprogs
feature profile. No network adapter, folder or clipboard sharing, guest automounters,
udisks2, desktop, swap activation, MD or LVM autoactivation. Verify these conditions
before attachment. Read-only input ISO for the signed material, no private key.
Use mains power and prevent sleep. No raw Mac disk mapping or shared filesystem.

After separate authorization only, remove other external storage from consideration
by disconnecting it safely. Require host mount veto including reconnect, USB capture
and evidence of exclusive guest ownership before any write. UTM prompt alone
does not prove this. Ignore macOS initialization prompts. If exclusivity is unknown,
the host mounts a volume, USB resets, I/O fails, sleep occurs or identity changes,
stop. Never resume an interrupted write. Re-inventory and obtain fresh erase consent.
First prove transfer with disposable USB hardware or an approved read-only trial.
No fallback to a raw device path.

## Before erasure

* MP-6 Verify the owner key against its out-of-band pin, signature, purpose
  cf20-acquisition-boot/v1, source, run, workflow and all digests. Re-extract the
  ESP from the authenticated acquisition image and compare every byte. Independently
  check the active boot configuration, initrd init, capture_console.py and
  capture_writer.py against the approved source. Reject rescue-only media.
* MP-1/3 Require one whole USB disk with unique reliable USB by-id and 512-byte
  logical sectors. Bind whole-device capacity (never volume size), serial, USB
  topology, by-id resolution, sysfs realpath, major:minor and diskseq privately.
  Reject ambiguous identity, system ancestry, mounts in any namespace, swaps,
  open consumers and holders on parent or descendants. Recheck before every
  modifying step. Do not use a disk number or label as authority.
* Independently calculate the two aligned ranges from the whole-device size,
  GPT usable bounds and exact signed ESP length. ESP first at 1 MiB, Linux
  filesystem second immediately after ESP through the last full aligned extent.
  Reject overflow, overlap or insufficient capacity. Require separate explicit
  confirmation of the identified device and irreversible erasure.

## Provisioning gates after consent

1. MP-5 Inspect signatures on old children and parent. Stop on unexpected arrays,
   encryption or nested storage. Clear approved old child signatures before the
   parent with wipefs. Recheck ownership after each change. Create fresh GPT.
2. MP-1 Require blockdev --rereadpt and bounded udevadm settle success. Validate
   both GPT copies, types and exactly two children. Compare sfdisk JSON start/size
   and kernel sysfs start/size to the independent plan, including child parentage
   and device numbers. Repeat before each partition write. Stop on stale nodes.
   Clear residual signatures on both new partitions and require empty probes.
3. Copy only the authenticated ESP to partition one. MP-4 Format partition two
   unmounted as ext4 with 4096-byte blocks, zero reserved percentage, nodiscard,
   root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0. Set inode 2 mode
   040700 offline with debugfs. No generation, LUKS file or read-write mount.
4. MP-2 Sync, flush, set both children and parent read-only and verify all three.
   Check GPT again. Compare the entire ESP and SHA-256 to signed input, check FAT
   without repair. Require unambiguous blkid -p type and UUID, clean dumpe2fs
   header without needs_recovery, same features as the tested fixture, root inode
   directory 0:0 mode 0700 and e2fsck -fn exit 0. Only for availability and
   emptiness mount ro,noload,nodev,nosuid,noexec. Require no entries except
   empty lost+found and f_bavail times f_frsize >= writer ceiling plus reserve.
   Unmount. Keep UUID, build identity and verification record private.
5. Under uninterrupted host mount veto reconnect read-only, independently bind
   the new session to the same stable physical identity and repeat all checks.
   No further writes. Boot, acquisition and restoration each need separate approval.

ARM64 CI tests synthetic nonbootable FAT contents through cold readback only.
x86_64 CI uses a synthetic loop disk for preparation and QEMU USB for boot and capture.
It cannot attest macOS exclusivity, actual bridge identity, power-loss behavior,
physical free space, firmware trust or the private owner's signature.

## MR-1 fixed operator matrix (option 2, review only, not approved)

Never paste the matrix as a script. One operator may use two passes. Record a private independent plan first,
then check each command and actual output against that frozen plan before
continuing. Require a second calculation of LAST from the last usable LBA
rounded down to a complete aligned span. This detects transcription mistakes,
but is not independent human review. Stop on uncertainty.
Do not execute without owner approval for the manual method and later separate
device-specific consent. Any mismatch, missing command or incomplete observation
stops the entire session. Keep the transcript private and in RAM.
Use a root Bash session with set -euo pipefail and LC_ALL=C. Variables are labels
for independently checked inputs, never guessed or auto-selected. D is a stable
whole USB by-id path. P and Q are its partition by-id links, freshly resolved
after reread. E is authenticated esp.bin on immutable input. F is the pinned
ext4.profile from the successful x86_64 job. M is a new empty tmpfs-backed
mountpoint. Use the same tool versions. No -F override on physical media.

### Read-only planning and repeated manual gates

Run these checks before **each** mutation and after any topology event.
Resolve all links again. Only the identified device and expected children may
change their partition metadata. Retain the whole-device binding from step 1.

1. `readlink -e "$D"`, `udevadm info --query=property --name="$D"`,
   `udevadm info --query=path --name="$D"`, `blockdev --getdiskseq "$D"`,
   `blockdev --getss "$D"`, `blockdev --getsz "$D"`,
   `lsblk -bp -o NAME,TYPE,TRAN,MAJ:MIN,PKNAME,SIZE,LOG-SEC,FSTYPE,MOUNTPOINTS`.
   Require unique USB serial and unchanged topology, dev_t, diskseq and capacity.
   N is whole 512-byte sector count. Require `stat -c %s "$E"` = 1073741824.
   Calculate `printf '%s\n' "$(( (N-33)/2048*2048-1 ))"` as inclusive LAST.
   Stop unless LAST exceeds 2099200 with sufficient space.
2. MR-2 manual only. Require no active multipathd including socket activation,
   no automount/assembly services, no hidden namespaces or inaccessible processes.
   Check `systemctl list-units --all`, `lsns -t mnt`, `cat /proc/swaps`,
   `lsblk -s -p`, `findmnt -A`. For each namespace representative PID use
   `nsenter -t "$PID" -m -- findmnt -A -o MAJ:MIN,SOURCE,TARGET`.
   For parent and every child X use `ls -A "/sys/class/block/$(basename "$(readlink -e "$X")")/holders"`,
   `lsof -nP "$X"`, `fuser -v "$X"`, `wipefs -n "$X"`.
   Require no consumers, no tool errors or warnings and only expected signatures.
   Also require independent host exclusion evidence. Before consent, in the offline guest only, rehearse on a fresh sparse
   regular file in a new private directory on the guest system volume with
   sufficient real free space and sparse support. Never use the USB volume.
   Require the file not to exist and use a new directory from mktemp -d.
   Run `truncate -s "$(( (LAST-2099200+1)*512 ))" trial.fs`,
   `mkfs.ext4 -b4096 -m0 -E nodiscard,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0 trial.fs`,
   `dumpe2fs -h trial.fs`. Require the exact feature list from F and
   adequate capacity. Never update F to make this pass. This is a one-time
   preflight per plan, not part of the repeated checks. Stop here for review.
3. After GPT creation and before each child mutation run `sgdisk -v "$D"`,
   `sfdisk -J "$D"` and resolve both children. For each X use
   `cat "/sys/class/block/$(basename "$(readlink -e "$X")")"/{partition,start,size,dev}`.
   Mandatory additional read-only check at each gate 3, including reconnect,
   from the trusted script directory with pipefail:
   `sfdisk -J "$(readlink -e "$D")" | python3 -IB check_media_layout.py "$D"`.
   Require GPT-KERNEL-MATCH and zero exit. This does not replace identity checks.
   Explicitly match dev_t (major:minor) for the parent and both children
   manually. The checker does not verify dev_t or persistent USB identity.
   At every handoff, ejection and reconnection require the same unique
   hardware identifier privately. A label is insufficient. No host release
   or reconnect without separate approval covering incidental sync, journal
   and repair writes. Any host mount veto must be reviewed, target-specific
   and tested before use. It cannot guarantee zero writes.
   Require only ESP (1,2048,2097152) and Linux filesystem
   (2,2099200,LAST-2099200+1), with matching parent, types, ranges and dev_t.

### Locked write checklist (requires separate authorization)

Repeat gates 1–2 for each command and gate 3 once the new GPT exists.
For old children X one at a time, then D, use `wipefs -a "$X"` with X rebound
to the verified parent last. Confirm empty probes after each. Then
`sgdisk -o -n 1:2048:2099199 -t 1:ef00 -n "2:2099200:$LAST" -t 2:8300 "$D"`,
`blockdev --rereadpt "$D"`, `udevadm settle --timeout=30`. Require gate 3.
For X in P then Q use `wipefs -a "$X"`, `wipefs -n "$X"` and require empty.
Use `dd if="$E" of="$P" bs=1M conv=fsync status=none`,
`mkfs.ext4 -b4096 -m0 -E nodiscard,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0 "$Q"`,
`debugfs -w -R 'set_inode_field / mode 040700' "$Q"`, then `sync`.
For X in P,Q,D in order use `blockdev --flushbufs "$X"`, `blockdev --setro "$X"`.

### Verification and independent recheck

Require `blockdev --getro "$X"` = 1 on all three. Repeat gates 1–3.
Use `cmp "$E" "$P"`, `sha256sum "$P"`, `fsck.fat -n "$P"`,
`blkid -p -s TYPE -o value "$Q"`, `blkid -p -s UUID -o value "$Q"`,
`dumpe2fs -h "$Q"`, `debugfs -R 'stat <2>' "$Q"`, `e2fsck -fn "$Q"`.
Require all provisioning gate 4 conditions. Compare feature tokens in order with
`cat "$F"`. Never regenerate F locally. Use
`mount -o ro,noload,nodev,nosuid,noexec "$Q" "$M"`, `ls -A "$M"`,
`ls -A "$M/lost+found"`, `stat -f -c '%a %S' "$M"` (multiply both integers),
`umount "$M"`. On reconnect, assume USB redirection provides no write protection.
Keep host exclusion and guest automount suppression in force. Immediately
after gate 1 identity verification, before mounting, probing filesystems
or checking them, run `blockdev --setro "$X"` for D, P and Q and check
`blockdev --getro "$X"` returns 1 for each. Repeat verification only. No repairs.
