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

export LC_ALL=C
[[ $# == 0 && -f combined.img && ! -L combined.img ]]
sha256sum -c components.sha256
mcopy -i esp ::/cf20-rescue-initrd inspect.gz
cmp inspect.gz initrd
for entry in init capture_console.py capture_writer.py; do
  gzip -dc inspect.gz | cpio -i --to-stdout "$entry" | cmp - "root/$entry"
done

features(){ dumpe2fs -h "$1" | grep '^Filesystem features:'; }
# Old table and two stale filesystem signatures
sgdisk -o -n 1:2048:+32M -n 2:67584:+64M combined.img
attach(){
  dev=$(losetup --find --show --partscan --sector-size 512 "$@" combined.img)
  [[ $dev =~ ^/dev/loop[0-9]+$ ]]
  sys=/sys/class/block/$(basename "$dev")
  seq=$(cat "$sys/diskseq")
  a=$dev'p1'; b=$dev'p2'
}
guard(){
  [[ $(cat "$sys/diskseq") == "$seq" && $(blockdev --getss "$dev") == 512 &&
     $(cat "$sys/loop/backing_file") == "$PWD/combined.img" ]] || return 1
  for node in "$dev" "$a" "$b"; do
    [[ -b $node ]] || continue
    [[ -z $(ls -A "/sys/class/block/$(basename "$node")/holders") ]] || return 1
    if findmnt -rn -S "$node" >/dev/null; then return 1; fi
  done
}
layout(){
  guard || return 1
  [[ $(find "$(readlink -f "$sys")" -mindepth 2 -maxdepth 2 -name partition | wc -l) == 2 ]] || return 1
  sgdisk -v "$dev" | grep -q 'No problems found' || return 1
  sfdisk -J "$dev" | python3 -IB "$SRC/check_media_layout.py" "$dev" || return 1
}
attach
trap 'if guard; then losetup -d "$dev"; fi' EXIT
udevadm settle --timeout=30
guard
if layout 2>/dev/null; then exit 1; fi
if seq=invalid guard; then exit 1; fi
for child in "$a" "$b"; do
  guard
  mkfs.ext2 -q -F "$child"
  [[ $(blkid -p -s TYPE -o value "$child") == ext2 ]]
  guard
  wipefs -a "$child"
  [[ -z $(wipefs -n --noheadings "$child") ]]
done
guard
wipefs -a "$dev"
guard
sgdisk -o -n 1:2048:+1G -t 1:ef00 -n 2:2099200:+256M -t 2:8300 "$dev"
blockdev --rereadpt "$dev"
udevadm settle --timeout=30
layout
sfdisk -J "$dev" >valid.json
# MV-1: retain the real valid GPT. Only simulate stale kernel information.
python3 -IB - "$SRC/check_media_layout.py" <<'PY'
import json, runpy, sys
check = runpy.run_path(sys.argv[1])["check"]
with open("valid.json") as stream:
    table = json.load(stream)["partitiontable"]
disk = table["device"]
good = {1: (disk+"p1", 2048, 2097152), 2: (disk+"p2", 2099200, 524288)}
check(table, disk, 1282*2048, good)
for i in (1, 2):
    for field in (1, 2):
        stale = list(good[i])
        stale[field] -= 1
        try:
            check(table, disk, 1282*2048, {**good, i: tuple(stale)})
        except ValueError:
            print("MV-1 STALE-KERNEL-STOP", i, field)
        else:
            raise SystemExit("stale partition accepted")
PY
for key in start size; do
  python3 -c 'import json,sys;t=json.load(open("valid.json"));t["partitiontable"]["partitions"][1][sys.argv[1]]+=1;print(json.dumps(t))' "$key" >bad.json
  if python3 -IB "$SRC/check_media_layout.py" "$dev" <bad.json; then exit 1; fi
done
layout
mkfs.ext2 -q -F "$a"
layout
mkfs.ext2 -q -F "$b"
for part in "$a" "$b"; do
  layout
  wipefs -a "$part"
  [[ -z $(wipefs -n --noheadings "$part") ]]
done
layout
dd if=esp of="$a" bs=1M conv=fsync status=none
layout
mkfs.ext4 -q -F -b4096 -m0 -E nodiscard,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0 "$b"
layout
debugfs -w -R 'set_inode_field / mode 040700' "$b"
sync
for d in "$a" "$b" "$dev"; do blockdev --flushbufs "$d"; blockdev --setro "$d"; done
verify(){
  layout
  for d in "$a" "$b" "$dev"; do [[ $(blockdev --getro "$d") == 1 ]]; done
  cmp esp "$a"
  [[ $(sha256sum <esp) == "$(sha256sum <"$a")" ]]
  fsck.fat -n "$a"
  [[ $(blkid -p -s TYPE -o value "$b") == ext4 ]]
  dumpe2fs -h "$b" >header
  if grep -w needs_recovery header; then exit 1; fi
  grep -E '^Filesystem state: +clean$' header
  grep -E '^Reserved block count: +0$' header
  grep -E '^Block size: +4096$' header
  features "$b" | tee observed
  awk '{$1=$2="";sub(/^  /,"");print}' observed | cmp - "$SRC/ext4.profile"
  debugfs -R 'stat <2>' "$b" >inode
  grep -E 'Type: directory +Mode: +0700' inode
  grep -E 'User: +0 +Group: +0 ' inode
  e2fsck -fn "$b"
  blkid -p -s UUID -o value "$b" | cmp - uuid
  mount -o ro,noload,nodev,nosuid,noexec "$b" container
  python3 -c 'import os;s=os.statvfs("container");assert s.f_bavail*s.f_frsize>=160*1024**2'
  [[ $(ls -A container) == lost+found && -d container/lost+found && -z $(ls -A container/lost+found) ]]
  umount container
}
blkid -p -s UUID -o value "$b" >uuid
test -s uuid
sha256sum combined.img >freeze
verify
guard
losetup -d "$dev"
udevadm settle --timeout=30
attach --read-only
udevadm settle --timeout=30
verify
guard
losetup -d "$dev"
trap - EXIT
sha256sum -c freeze
echo MP-COLD-READBACK-PASS
if [[ $(uname -m) == aarch64 ]]; then exit 0; fi
sgdisk -v combined.img | grep 'No problems found'
dd if=combined.img bs=1M skip=1 count=1024 status=none | cmp - esp
sha256sum combined.img internal.img cf20-rescue.img >initial

sha256sum <esp | cut -d' ' -f1 >esp.pin
head -c32 /dev/urandom >key
for mode in deny acquire; do
  cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd vars.fd
  python3 -IB "$SRC/capture_qemu.py" "$mode"
  if [[ $mode != acquire ]]; then sha256sum -c initial; fi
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
