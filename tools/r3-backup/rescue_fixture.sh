# Sourced only by the disposable Linux rehearsal, inside unshare.
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted ]]
[[ $PWD == /mnt/r3.* && ! -e synthetic.img && ! -L synthetic.img ]]
mkdir initrd vault mac
mkdir -p initrd/{bin,dev,proc,sys}
cp /bin/busybox initrd/bin/
mknod -m 600 initrd/dev/console c 5 1
cat >initrd/init <<'INIT'
#!/bin/busybox sh
set -e
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
echo "RESCUE-INIT"
if ! /bin/busybox grep -Eq ' (ext4|vfat|swap) ' /proc/mounts && [ "$(/bin/busybox wc -l </proc/swaps)" -eq 1 ]; then
  echo "RESCUE-RAM-NO-AUTOMOUNT"
fi
/bin/busybox poweroff -f
INIT
chmod 755 initrd/init
(cd initrd && find . -print0 | cpio --null -o -H newc | gzip -1) >initrd.gz
kernel=$KERNEL
test -s "$kernel"
cat >grub.cfg <<'GRUB'
insmod part_gpt
insmod fat
insmod linux
search --no-floppy --file --set=root /rescue-kernel
linux /rescue-kernel console=ttyS0 panic=1 quiet rdinit=/init
initrd /rescue-initrd
boot
GRUB
grub-mkstandalone --modules='part_gpt fat search search_fs_file linux' -O x86_64-efi -o BOOTX64.EFI "boot/grub/grub.cfg=grub.cfg"
truncate -s 256M esp.img
mkfs.vfat -F32 -i 1234ABCD esp.img
mmd -i esp.img ::/EFI ::/EFI/BOOT
mcopy -i esp.img BOOTX64.EFI ::/EFI/BOOT/
mcopy -i esp.img "$kernel" ::/rescue-kernel
mcopy -i esp.img initrd.gz ::/rescue-initrd
truncate -s 7G synthetic.img
sgdisk -o -n 1:2048:+256M -t 1:ef00 -u 1:00000000-0000-0000-0000-000000000003 -n 2:0:+6G -t 2:8300 synthetic.img
sgdisk -v synthetic.img | grep 'No problems found'
dd if=esp.img of=synthetic.img bs=1M seek=1 conv=notrunc status=none
offset=$(sgdisk -i 2 synthetic.img | awk '/First sector:/ {print $3*512}')
test "$offset" = 269484032
mkfs.ext4 -q -F -b 4096 -E offset="$offset" synthetic.img 1572864
mountvault() {
  mount -t ext4 -o "loop,offset=$offset,sizelimit=6442450944,nodev,nosuid,noexec,$1" synthetic.img vault
}
mountvault rw
bootcheck() {
  cp /usr/share/OVMF/OVMF_VARS_4M.fd vars.fd
  timeout 100 qemu-system-x86_64 -machine q35,accel=tcg -cpu max -m 1024 -nic none \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive if=pflash,format=raw,file=vars.fd -device qemu-xhci \
    -drive if=none,format=raw,readonly=on,file=synthetic.img,id=usbroot \
    -device usb-storage,drive=usbroot,bootindex=1 -display none -serial file:serial.log \
    -monitor none -no-reboot </dev/null || { tail -80 serial.log; return 1; }
  if grep -qi 'kernel panic' serial.log; then tail -80 serial.log; return 1; fi
  grep -F RESCUE-RAM-NO-AUTOMOUNT serial.log || { tail -80 serial.log; return 1; }
}
