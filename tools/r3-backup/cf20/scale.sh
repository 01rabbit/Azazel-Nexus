#!/bin/bash
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $PWD == /mnt/cf20.* ]]
umask 077
echo CF20-SCALE-START
mkdir scale
cd scale
mkdir sysroot sysroot/{bin,sbin,dev,etc} data protected vault store check
cp /bin/busybox sysroot/bin/
ln -s busybox sysroot/bin/sh
mknod sysroot/dev/console c 5 1
printf 'restored-root' >sysroot/etc/marker
printf 'loop-data' >data/marker
printf 'protected' >protected/marker
cat >sysroot/sbin/init <<'EOF'
#!/bin/sh
set -eu
test "$$" = 1
test "$(/bin/busybox cat /etc/marker)" = restored-root
echo CF20-RESTORED-OS-PID1 >/dev/console
/bin/busybox poweroff -f
EOF
chmod 755 sysroot/sbin/init
cp -a ../root boot
mkdir boot/newroot
cat >boot/init <<'EOF'
#!/bin/busybox sh
set -eu
export PATH=/bin:/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t efivarfs -o ro none /sys/firmware/efi/efivars
mount -t securityfs none /sys/kernel/security
EOF
sed -n '/^flag() {/,/^log CF20-SECURE-BOOT/{ /^log /!p; }' ../root/init >>boot/init
cat >>boot/init <<'EOF'
for m in ahci sd_mod ext4; do
    /sbin/modprobe "$m" || echo "CF20-MODULE-FAILED-$m"
done
for i in 1 2 3 4 5 6 7 8 9 10; do
    test ! -b /dev/sda2 || break
    sleep 1
done
test "$(cat /sys/class/block/sda/size)" = 503316480
test ! -e /dev/sdb
test -b /dev/sda2 || { echo CF20-NO-RESTORED-ROOT; exit 1; }
mount -t ext4 -o ro,noload /dev/sda2 /newroot
echo CF20-RESTORED-SECURE-BOOT
exec /bin/busybox switch_root /newroot /sbin/init
EOF
chmod 755 boot/init
(cd boot && find . -print0 | cpio --null -o -H newc | gzip -1) >boot.cpio
truncate -s 320M efi
mkfs.vfat -F32 efi
mkdir payload
mcopy -s -i ../esp ::/EFI ::/boot ::/cf20-rescue-kernel payload/
sed 's/console=ttyS0 console=tty0/console=ttyS0/;s/panic=0/panic=1/' ../grub.cfg >cfg
for dir in EFI/BOOT EFI/ubuntu boot/grub; do cp cfg "payload/$dir/grub.cfg"; done
mcopy -s -i efi payload/EFI ::/
mmd -i efi ::/boot
mcopy -s -i efi payload/boot/grub ::/boot/
mcopy -i efi payload/cf20-rescue-kernel ::/cf20-rescue-kernel
mcopy -i efi boot.cpio ::/cf20-rescue-initrd
# Only fresh loop devices backed by this private lab's files.
declare -a loops=() maps=()
cleanup() {
  set +e
  umount nested 2>/dev/null
  umount check 2>/dev/null
  umount store 2>/dev/null
  for m in "${maps[@]}"; do cryptsetup close "$m" 2>/dev/null; done
  umount vault 2>/dev/null
  for l in "${loops[@]}"; do losetup -d "$l"; done
}
trap cleanup EXIT

# Only retry EBUSY for known mounts in this disposable namespace.
# No lazy/forced detach: keep the gate closed if references persist.
release_fixture() {
  python3 -IB - "$PWD/$1" <<'PY'
import ctypes
import errno
import os
import sys
import time

path = os.fsencode(sys.argv[1])
if os.path.basename(path) not in (b"nested", b"check"):
    raise ValueError("unexpected fixture")
unmount = ctypes.CDLL(None, use_errno=True).umount2
unmount.argtypes = [ctypes.c_char_p, ctypes.c_int]
unmount.restype = ctypes.c_int
for attempt in range(21):
    if unmount(path, 0) == 0:
        break
    code = ctypes.get_errno()
    if code != errno.EBUSY or attempt == 20:
        raise OSError(code, os.strerror(code))
    time.sleep(0.25)
PY
}
attach() {
  local f=$1; shift
  dev=$(losetup -f --show "$@" "$f")
  loops+=("$dev")
  test "$(losetup -nO BACK-FILE "$dev")" = "$PWD/$f"
}
fs() {
  mkfs.ext4 -F -q -b 4096 -m0 -N 8192 -O ^has_journal -E nodiscard,lazy_itable_init=1 "$@"
}
prefix=scale-$$
unlock() {
  local key=$1 path=$2; shift 2
  map=$prefix-$key
  printf '%s' "$key" | cryptsetup open --key-file - --type luks2 "$@" "$path" "$map"
  maps+=("$map")
  mapped=/dev/mapper/$map
}
seal() {
  printf '%s' "$1" | cryptsetup luksFormat --type luks2 --batch-mode --pbkdf pbkdf2 --key-file - "$2"
}
truncate -s 20G sysroot/data.loop
fs -d data sysroot/data.loop
truncate -s 257698037760 source.img
sgdisk -o -a 1 -n 1:2048:657407 -t 1:ef00 -n 2:657408:484440063 -t 2:8300 -n 3:484440064:501217279 -t 3:8200 -n 4:501217280:503314431 -t 4:8309 source.img
dd if=efi of=source.img bs=1M seek=1 conv=notrunc,sparse status=none
attach source.img --offset $((657408*512)) --sizelimit 247696719872
fs -d sysroot "$dev"
attach source.img --offset $((484440064*512)) --sizelimit 8589934592
mkswap "$dev"
attach source.img --offset $((501217280*512)) --sizelimit 1073741824
seal protect "$dev"
unlock protect "$dev"
fs -d protected "$mapped"
cryptsetup close "$map"
sgdisk -v source.img | grep 'No problems found'
# An independent lab key and pin outside both model disks. No owner authority.
mkdir authority
openssl genpkey -algorithm ED25519 -out authority/key
openssl pkey -in authority/key -pubout -out authority/public
keypin=$(sha256sum authority/public | cut -d' ' -f1)
[[ $keypin =~ ^[0-9a-f]{64}$ ]]
readonly keypin
hash_full() {
  python3 -IB - "$1" <<'PY'
import hashlib, sys
with open(sys.argv[1], "rb") as f:
    print(hashlib.file_digest(f, "sha256").hexdigest())
PY
}
record() {
  printf 'purpose=cf20-cold-lab/v1\nrun=%s\nsource=%s\nbytes=257698037760\nsha256=%s\n' "$GITHUB_RUN_ID" "$GITHUB_SHA" "$1"
}
raw_hash=$(hash_full source.img)
[[ $raw_hash =~ ^[0-9a-f]{64}$ ]]
record "$raw_hash" >authority/statement
openssl pkeyutl -sign -rawin -inkey authority/key -in authority/statement -out authority/sig
unlink authority/key
verified_copy() {
  local pub=$1 statement=$2 src=$3 h
  [[ ! -e restored.img && ! -L restored.img && -f $src && ! -L $src ]] || return 1
  [[ $(sha256sum "$pub" | cut -d' ' -f1) == "$keypin" ]] || return 1
  openssl pkeyutl -verify -pubin -rawin -inkey "$pub" -in "$statement" -sigfile authority/sig || return 1
  [[ $(stat -c %s "$src") == 257698037760 ]] || return 1
  h=$(hash_full "$src") || return 1
  [[ $h =~ ^[0-9a-f]{64}$ ]] || return 1
  record "$h" | cmp - "$statement" || return 1
  dd if="$src" of=restored.img bs=4M conv=sparse,excl status=none || return 1
  test "$(stat -c %s restored.img)" = 257698037760 || return 1
  local copied
  copied=$(hash_full restored.img) || return 1
  [[ "$copied" == "$h" ]] || return 1
  record "$copied" | cmp - "$statement" || return 1
  echo CF20-DESTINATION-SHA256-PASS
}
echo CF20-LAB-SIGNED
truncate -s 962072674304 usb.img
sgdisk -o -n 1:2048:+1G -t 1:ef00 -n 2:2099200:0 -t 2:8300 usb.img
dd if=../esp of=usb.img bs=1M seek=1 conv=sparse,notrunc status=none
attach usb.img --offset $((2099200*512)) --sizelimit $((962072674304-2099200*512-1048576))
outer=$dev
fs "$outer"
mount -o noatime,nosuid,nodev,noexec "$outer" vault
for spec in disk:4G offline:24G full:256G; do
  key=${spec%:*}
  truncate -s "${spec#*:}" vault/$key
  seal "$key" vault/$key
  unlock "$key" vault/$key
  fs "$mapped"
  mount -o nosuid,nodev,noexec "$mapped" store
  case "$key" in
    disk) cp -r ../content/capture store/ ;;
    offline) cp --sparse=always sysroot/data.loop store/; dd if=source.img of=store/protect bs=1M iflag=skip_bytes skip=$((501217280*512)) count=1024 conv=sparse status=none ;;
    full) cp --sparse=always source.img store/raw ;;
  esac
  umount store
  cryptsetup close "$map"
done
sha256sum vault/disk | cut -d' ' -f1 >disk.pin
umount vault
# Verify GPT records directly; do not infer partition geometry from loop offsets.
python3 -IB - <<'PY'
import struct
from pathlib import Path
def partitions(name, length, count):
    assert Path(name).stat().st_size == length
    with open(name, "rb") as f:
        f.seek(512)
        hdr = f.read(512)
        assert hdr[:8] == b"EFI PART"
        lba, n, stride = struct.unpack_from("<QII", hdr, 72)
        assert n >= count and stride == 128
        f.seek(lba * 512)
        entries = [f.read(stride) for _ in range(n)]
        assert sum(bool(any(e[:16])) for e in entries) == count
        return [struct.unpack_from("<QQ", e, 32) for e in entries[:count]]
assert partitions("source.img", 257698037760, 4) == [
    (2048,657407),(657408,484440063),(484440064,501217279),(501217280,503314431)]
usb = partitions("usb.img", 962072674304, 2)
assert usb[0] == (2048,2099199) and usb[1][0] == 2099200
print("CF20-GEOMETRY-PASS")
PY
dd if=usb.img bs=1M skip=1 count=1024 status=none | cmp - ../esp
sync -f usb.img
python3 -IB "$SRC/sparse_lab.py" control
python3 -IB "$SRC/sparse_lab.py" >extents
stat -c '%n %s %y' usb.img source.img >before
cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd vars.fd
python3 -IB "$SRC/qemu.py" scale
stat -c '%n %s %y' usb.img source.img | cmp - before
python3 -IB "$SRC/sparse_lab.py" | cmp - extents
echo CF20-MEDIA-CONTENT-PASS
echo CF20-SCALED-USB-BOOT-PASS
mount -o ro,noload,nodev,nosuid,noexec "$outer" vault
for key in disk offline full; do
  unlock "$key" vault/$key --readonly
  mount -o ro,noload,nodev,nosuid,noexec "$mapped" store
  case "$key" in
    disk) for f in ../content/capture/*; do cmp "$f" "store/capture/${f##*/}"; done ;;
    offline) cmp sysroot/data.loop store/data.loop
      dd if=source.img bs=1M iflag=skip_bytes skip=$((501217280*512)) count=1024 status=none | cmp - store/protect ;;
    full)
      sed 's/cold-lab/wrong/' authority/statement >wrong
      if verified_copy authority/public wrong store/raw; then exit 1; fi
      if verified_copy ../test-public.pem authority/statement store/raw; then exit 1; fi
      truncate -s 257698037760 empty.raw
      if verified_copy authority/public authority/statement empty.raw; then exit 1; fi
      test ! -e restored.img
      echo CF20-SIGNATURE-NEGATIVES-PASS
      verified_copy authority/public authority/statement store/raw
      echo CF20-VERIFIED-COPY-PASS ;;
  esac
  umount store
  cryptsetup close "$map"
done
umount vault
echo CF20-THREE-VAULTS-PASS
test "$(stat -c %s restored.img)" = 257698037760
cmp source.img restored.img
sgdisk -v restored.img | grep 'No problems found'
echo CF20-257698037760-BYTES-PASS
attach restored.img -r --offset $((501217280*512)) --sizelimit 1073741824
unlock protect "$dev" --readonly
mount -o ro,noload,nodev,nosuid,noexec "$mapped" check
cmp protected/marker check/marker
release_fixture check
cryptsetup close "$map"
attach restored.img -r --offset $((657408*512)) --sizelimit 247696719872
mount -o ro,noload,nodev,nosuid,noexec "$dev" check
mkdir nested
mount -o loop,ro,noload,nosuid,nodev,noexec check/data.loop nested
cmp data/marker nested/marker
release_fixture nested
release_fixture check
echo CF20-RESTORED-DATA-PROTECTED-PASS
cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd vars.fd
timeout 160 qemu-system-x86_64 -machine q35,smm=on,accel=tcg -cpu max -m 2048 -nic none \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
  -drive if=pflash,format=raw,file=vars.fd -drive file=restored.img,if=ide,format=raw,snapshot=on \
  -display none -serial file:boot.log -no-reboot || { tail -80 boot.log; exit 1; }
if grep -q 'Kernel panic' boot.log; then tail -80 boot.log; exit 1; fi
grep CF20-RESTORED-SECURE-BOOT boot.log
grep CF20-RESTORED-OS-PID1 boot.log
echo CF20-RESTORED-BOOT-PASS
