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
