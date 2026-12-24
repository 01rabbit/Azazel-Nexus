#!/bin/bash
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $PWD == /mnt/cf20.* ]]
umask 077
mkdir -m700 files container authority
printf 'capture lab' >files/demo
truncate -s 64M internal.img
sgdisk -o -n 1:2048:+16M -t 1:8300 -n 2:34816:+32M -t 2:8300 internal.img
dd if=/dev/urandom of=internal.img bs=1M seek=1 count=16 conv=notrunc status=none
mkfs.ext4 -q -F -d files -b4096 -E offset=17825792 internal.img 8192
dd if=/dev/urandom of=internal.img bs=1M seek=60 count=1 conv=notrunc status=none
sha256sum internal.img >cold.sha256

truncate -s 1282M combined.img
sgdisk -o -n 1:2048:+1G -t 1:ef00 -n 2:2099200:+256M -t 2:8300 combined.img
dd if=esp of=combined.img bs=1M seek=1 conv=notrunc status=none
truncate -s 256M fixture.fs
mkfs.ext4 -q -F -b4096 fixture.fs
debugfs -w -R 'set_inode_field / mode 040700' fixture.fs
dd if=fixture.fs of=combined.img bs=1M seek=1025 conv=notrunc status=none
sgdisk -v combined.img | grep 'No problems found'
dd if=combined.img bs=1M skip=1 count=1024 status=none | cmp - esp
sha256sum combined.img internal.img cf20-rescue.img >initial
blkid -p -s UUID -o value fixture.fs >uuid
sha256sum <esp | cut -d' ' -f1 >esp.pin
head -c32 /dev/urandom >key
for mode in size uuid pin key deny acquire; do
  cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd vars.fd
  python3 -IB "$SRC/capture_qemu.py" "$mode" | tee "$mode.out"
  if [[ $mode == acquire ]]; then
    [[ $(grep -xc -- "CAP-CLOSED-UNSIGNED" "$mode.out") == 1 ]]
  else
    [[ $(grep -xc -- "DENIED-$mode" "$mode.out") == 1 ]]
    sha256sum -c initial
  fi
done
sha256sum -c cold.sha256
dd if=combined.img bs=1M skip=1 count=1024 status=none | cmp - esp
mkdir outer
mount -t ext4 -o loop,ro,noload,nodev,nosuid,noexec,offset=1074790400,sizelimit=268435456 combined.img outer
trap 'umount outer' EXIT
test -f outer/pending-1/AWAITING_SIGNATURE
test ! -e outer/pending-1/FAILED
cp outer/pending-1/unsigned.txt authority/doc
cp --reflink=never outer/pending-1/full.luks copy
sync copy
umount outer
trap - EXIT
openssl genpkey -algorithm ED25519 -out issuer
openssl pkey -in issuer -pubout -out authority/pub
openssl pkeyutl -sign -rawin -inkey issuer -in authority/doc -out authority/sig
pub=$(sha256sum <authority/pub | cut -d' ' -f1)
doc=$(sha256sum <authority/doc | cut -d' ' -f1)
cp --reflink=never copy returned
python3 -IB "$SRC/vault_stream.py" verify "$pub" "$doc" 1 returned
name="r3-capture-${PWD##*.}"
cryptsetup open --readonly --type luks2 --key-file key returned "$name"
trap 'cryptsetup close "$name"' EXIT
python3 -IB "$SRC/vault_stream.py" restore "$pub" "$doc" 1 returned "/dev/mapper/$name"
cryptsetup close "$name"
trap - EXIT
cmp internal.img isolated/verified.raw
sgdisk -v isolated/verified.raw | grep 'No problems found'
sha256sum -c components.sha256
echo CAP-GUEST-REPLICA-RESTORE-PASS
