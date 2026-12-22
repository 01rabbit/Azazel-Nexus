#!/bin/bash
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $PWD == /mnt/cf20.* ]]
umask 077
mkdir -p files/etc/azazel content/capture container
printf recovery >files/etc/azazel/demo
tar -C files -cf content/capture/R.tar etc/azazel/demo
for k in S offline; do tar -C files -cf "content/capture/$k.tar" --files-from /dev/null; done
python3 - <<'PY'
from pathlib import Path
import hashlib, json
p = Path("content/capture")
sha = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
f = Path("files/etc/azazel/demo")
doc = dict(candidate="c6594f5df3f328d6ae2ec34f2d2802d9f456b42b", rows={"R":{"etc/azazel/demo":[f.stat().st_mode,0,0,{},8,sha(f)]},"S":{},"offline":{}},
           sha256={k:sha(p/(k+".tar")) for k in ["R","S","offline"]})
(p/"manifest.json").write_text(json.dumps(doc))
PY
# Cold whole-disk fixture, including GPT, an ext4 volume and non-filesystem bytes.
truncate -s 64M internal.img
sgdisk -o -n 1:2048:+16M -t 1:8300 -n 2:34816:+32M -t 2:8300 internal.img
dd if=/dev/urandom of=internal.img bs=1M seek=1 count=16 conv=notrunc status=none
mkfs.ext4 -q -F -d files -b4096 -E offset=17825792 internal.img 8192
dd if=/dev/urandom of=internal.img bs=1M seek=60 count=1 conv=notrunc status=none
sha256sum internal.img >cold.sha256
cp internal.img content/whole.raw
truncate -s 160M disk
name="cf20-${PWD##*.}"
printf ' fixture ' | cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --key-file - disk
printf ' fixture ' | cryptsetup open --key-file - disk "$name"
trap 'cryptsetup close "$name"' EXIT
mkfs.ext4 -q -d content "/dev/mapper/$name"
cryptsetup close "$name"
trap - EXIT
ln disk container/disk
truncate -s 1282M combined.img
sgdisk -o -n 1:2048:+1G -t 1:ef00 -n 2:2099200:+256M -t 2:8300 combined.img
dd if=esp of=combined.img bs=1M seek=1 conv=notrunc status=none
mkfs.ext4 -q -F -d container -b4096 -E offset=1074790400 combined.img 65536
sgdisk -v combined.img | grep 'No problems found'
dd if=combined.img bs=1M skip=1 count=1024 status=none | cmp - esp
sha256sum combined.img internal.img cf20-rescue.img >initial
for mode in good reject; do
  cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd vars.fd
  python3 -IB "$SRC/qemu.py" "$mode"
  sha256sum -c initial
done
echo CF20-SINGLE-USB-PASS
# Only regular-file destinations in this private lab. Reopen the actual tested bytes.
mkdir outer inner
mount -t ext4 -o loop,ro,noload,nodev,nosuid,noexec,offset=1074790400,sizelimit=268435456 combined.img outer
trap 'umount outer' EXIT
cmp disk outer/disk
# Exercise closed ciphertext round trip with the primary filesystem offline.
mkdir replica returned
sha256sum <outer/disk > cipher.pin
cp --reflink=never outer/disk replica/full
sync replica/full
umount outer
trap - EXIT
! mountpoint -q outer || exit 1
sha256sum -c cipher.pin <replica/full
cp --reflink=never replica/full returned/full
sync returned/full
sha256sum -c cipher.pin <returned/full
printf ' fixture ' | cryptsetup open --readonly --type luks2 --key-file - returned/full "$name"
trap 'cryptsetup close "$name"' EXIT
test "$(blockdev --getro "/dev/mapper/$name")" = 1
mount -t ext4 -o ro,noload,nodev,nosuid,noexec "/dev/mapper/$name" inner
trap 'umount inner; cryptsetup close "$name"' EXIT
python3 -IB "$SRC/whole_lab.py"
sgdisk -v restored.img | grep 'No problems found'
cmp internal.img restored.img
dd if=restored.img of=volume bs=1M skip=17 count=32 status=none
e2fsck -fn volume
debugfs -R 'cat /etc/azazel/demo' volume | cmp - files/etc/azazel/demo
umount inner
cryptsetup close "$name"
echo CF20-REPLICA-ROUNDTRIP-PASS
trap - EXIT
sha256sum -c initial
echo CF20-WHOLE-DISK-PASS
bash "$SRC/compressed.sh"

# Disposable negative control only. No altered payload leaves the lab.
cp --sparse=always combined.img control.img
sed -i '/^    blockdev --setro /d' root/init
(cd root && find . -print0 | cpio --null -o -H newc | gzip -1) >control.initrd
mcopy -o -i control.img@@1048576 control.initrd ::/cf20-rescue-initrd
cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd vars.fd
python3 -IB "$SRC/qemu.py" control
sha256sum -c initial
echo CF20-RO-CONTROL-PASS
