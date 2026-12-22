# CF-20 offline rescue image (review candidate)

This x86-64 GPT **boot-only** image is intended for local console boot and
read-only recovery inspection. It is not a disk installer. Never write the
image to an existing combined or data disk. The GPT contains one ESP.
The lab copies that ESP byte-for-byte into one disposable USB GPT with an ext4 second partition. For the single-SSD layout, only
the exact verified 1 GiB ESP payload belongs on the independently prepared
first partition. GPT provisioning and use on hardware are not authorized.

## Trust and handoff

Only accept the exact successful run for the reviewed source. Independently
pin the downloaded artifact digest, driver commit and run ID. In a clean
directory, verify the detached Ed25519 signature over statement.txt,
check the statement's three file hashes, decompress to a new regular file,
and verify its SHA-256 against components.sha256. The ESP starts at byte
1048576 and is 1073741824 bytes. Check that range against the esp entry.
The compressed file and its digest alone are insufficient approval.

The signing key is **ephemeral CI test material**. Never use the included
test-public.pem as an owner trust root. The job uses distribution-signed
shim, GRUB and kernel. Their boot is tested under OVMF with SecureBoot=1,
SetupMode=0 and lockdown. The initramfs and GRUB config require independent
ESP verification before boot. The image does not enroll a key or modify
firmware. Before actual use obtain separate rescue approval for the exact
statement, an independent trusted verifier, and protection against changes
between verification and boot. No Nexus or Edge release key reuse.
The package versions follow runner repositories and are not reproducibly
pinned. A rebuild is a new artifact.

## Console and recovery boundary

No network configuration, SSH server, shell prompt, swap activation, automatic
filesystem mounts, installer or production signing secrets. Boot in UEFI
mode with Secure Boot on. The operator uses tty1 with a US keymap. Only
an explicitly chosen USB sdX2 partition is accepted. Independently confirm
physical identity and approved generation. Never guess based on a device
letter. The software read-only flags are not hardware write blockers.

The ext4 partition must contain a closed LUKS2 file named disk, with
capture/{manifest.json,R.tar,S.tar,offline.tar} at its inner filesystem root.
Enter the whole closed container SHA-256 from the independently authenticated
current approval, then its passphrase. The image only supports passphrase
unlock, not TPM, binary keyfiles or network unlock. The accepted root of
trust is the external digest, not the medium. No substitute for authorized
media enrollment and verification of rollback floors and audit history.

The image checks all archive hashes, validates R names and regular-file
hashes and stages only R regular bytes under hashed names on a 1 GiB
noexec tmpfs. No links, device nodes, modes or state are replayed. Staging
is discarded at shutdown. This is a recovery rehearsal, not a full-system
restore. The separate encrypted disk image and protected/data archives
remain governed by CF20-RESCUE.md. No overwrite or activation path.
Use an isolated physical console. Do not connect untrusted devices.

The network-isolated lab boots the combined USB twice (valid and invalid digest).
The guest stages R in RAM only. After shutdown the isolated runner mounts the
same synthetic USB file read-only, opens its LUKS2 file read-only and copies a
64 MiB cold GPT fixture to a new regular file. Check the independent digest,
GPT, exact disk bytes including free space, ext4 and a known file. No device
restore support is added to the boot image. The synthetic disk is not an OS
boot test or authorization to roll back a live ledger. The combined fixture
and disposable keys are never uploaded.

Both synthetic drives start writable, without snapshots. A third boot uses a disposable copy with setro omitted and must halt before selection. The test passphrase includes leading and trailing spaces.

## Logical capacity rehearsal (scale.sh)

Only GitHub-hosted synthetic storage in a private mount namespace without
network access. The runner prepares sparse files with 512-byte logical
sectors, checks GPT boundaries directly, and boots the same ESP on a
896 GiB USB model beside a 240 GiB SATA model.
The USB ext4 filesystem holds separate test-only LUKS2 files disk (4 GiB),
offline (24 GiB) and full (256 GiB). The rescue guest can read disk/capture
after unlock. The host compares size, mtime and a SHA-256 fingerprint over size,
data extent boundaries and all reported data bytes across that boot.
Holes read as zeros. A changed extent layout can also cause rejection.
This local fingerprint is not the raw file SHA-256. It independently
reopens the three files read-only, compares the selected test archives,
20 GiB loop and 1 GiB protected image, then compares every byte of the
restored disk. Finally only the restored disk is attached to fresh OVMF.
Require Secure Boot, lockdown, switch_root to the restored ext4 filesystem
and the marker from its BusyBox PID 1. No restored system is uploaded.

This does not benchmark physical capacity, high entropy, transfer time or
wear. No production OS, Nexus services, approvals or audit history are
present. The test keys are disposable. The boot-only review artifact is
never an authorized image for writing over a combined disk.

Before any field use, verify the old Edge slot against REQUIRED_R (0.2.3),
replace the three synthetic FILES rows with an independently checked map,
and renew v2 registration for its resulting digest. Stop on any mismatch.
For offline reproduction in a disposable development environment, run
`PYTHONPATH=src python3 -B -m pytest -q tools/r3-backup` from the repository
root. The separate migration suite is `python3 -B -m unittest discover -s review/r3-wan -v`.

## Approval scope and geometry

Geometry is invented for the lab. Keep hardware inventories, exact offsets, capacities and comparison records outside GitHub, logs and artifacts.
No device identifiers or production file contents are part of the fixture.

For the full disk test only, a separate throwaway Ed25519 key signs the
source SHA-256, size, purpose, workflow run and commit. The public key pin
stays outside both media. Altered statement, wrong key and same-sized
incorrect raw data must all fail before creating the destination. This
models a gate within one runner. Before returning success, the copy
function also checks destination size and full SHA-256 against the verified
record. The later independent byte comparison remains mandatory. It provides no production trust anchor,
physical media authentication, generation control or rollback permission.

A rescue approval must explicitly bind the exact run, commit, ZIP,
compressed and uncompressed image SHA-256 and entire ESP SHA-256. Record
the approved statement and verifier independently of the disk. Never
transfer approval to another build even if the source commit is unchanged.
This build is not reproducible. A test signature grants no field approval.

## Rescue revision pairing

Use the bundled [procedure](FULL-RECOVERY.md) from this exact tree. The
expected generation is supplied independently along with both pins. Fail
closed on missing or stale records. QEMU requires CF20-CODEC-READY for the
rescue initramfs, including the scaled USB boot. The separate restored
OS fixture in scale.sh tests its own minimal PID 1, not the rescue codec.
