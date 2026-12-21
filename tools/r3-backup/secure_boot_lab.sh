#!/bin/bash
# No host device input. Use only signed Ubuntu packages and a disposable ESP.
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted ]]
cd "$(mktemp -d)"
pkg=$(apt-cache depends linux-image-virtual | awk '/Depends: linux-image-[0-9].*generic$/ {print $2; exit}')
test -n "$pkg"
apt-get download "$pkg" shim-signed grub-efi-amd64-signed
for deb in *.deb; do dpkg-deb -x "$deb" tree; done
shim=$(find tree/usr/lib/shim -type f -name 'shimx64.efi.signed*' | sort | head -1)
grub=tree/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed
kernel=$(find tree/boot -name 'vmlinuz-*' | head -1)
for f in "$shim" "$grub" "$kernel"; do test -s "$f"; sbverify --list "$f" | grep -F 'signature 1'; done
mkdir -p root/{bin,dev,proc,sys}
cp /bin/busybox root/bin/
mknod root/dev/console c 5 1
cat >root/init <<'INIT'
#!/bin/busybox sh
set -e
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sysfs /sys
$B mount -t devtmpfs devtmpfs /dev
exec >/dev/ttyS0 2>&1
set -o pipefail
$B mount -t efivarfs none /sys/firmware/efi/efivars
cd /sys/firmware/efi/efivars
test "$($B cat SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | $B tail -c 1 | $B od -An -tu1 | $B tr -d '[:space:]')" = 1
test "$($B cat SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c | $B tail -c 1 | $B od -An -tu1 | $B tr -d '[:space:]')" = 0
$B grep -Eq '\[(integrity|confidentiality)\]' /sys/kernel/security/lockdown || {
  $B mount -t securityfs securityfs /sys/kernel/security
  $B grep -Eq '\[(integrity|confidentiality)\]' /sys/kernel/security/lockdown
}
test "$($B wc -l </proc/swaps)" -eq 1
if $B grep -Eq ' (ext4|vfat) ' /proc/mounts; then exit 1; fi
echo SECURE-UEFI-RAM-PASS
$B poweroff -f
INIT
chmod 755 root/init
(cd root && find . -print0 | cpio --null -o -H newc | gzip -1) >initrd
cat >grub.cfg <<'CFG'
search --no-floppy --file --set=root /vmlinuz
linux /vmlinuz console=ttyS0 panic=1 rdinit=/init
initrd /initrd
boot
CFG
truncate -s 256M esp
mkfs.vfat -F32 esp
mmd -i esp ::/EFI ::/EFI/BOOT ::/EFI/ubuntu ::/boot ::/boot/grub
mcopy -i esp "$shim" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i esp "$grub" ::/EFI/BOOT/grubx64.efi
mcopy -i esp "$kernel" ::/vmlinuz
mcopy -i esp initrd ::/initrd
for dir in EFI/BOOT EFI/ubuntu boot/grub; do mcopy -i esp grub.cfg ::/$dir/; done
# Synthetic offline approver. Never derive a pin from the volume being tested.
openssl genpkey -algorithm ED25519 -out fixture.secret
openssl pkey -in fixture.secret -pubout -out approval.pub
sha256sum esp | cut -d' ' -f1 >approved.digest
openssl pkeyutl -sign -rawin -inkey fixture.secret -in approved.digest -out approval.sig
unlink fixture.secret
check_esp() {
  openssl pkeyutl -verify -rawin -pubin -inkey approval.pub -in approved.digest -sigfile approval.sig || return 1
  dd if=usb.img bs=1M skip=1 count=256 status=none | sha256sum | cut -d' ' -f1 | cmp approved.digest -
}
truncate -s 512M usb.img
sgdisk -o -n 1:2048:+256M -t 1:ef00 -n 2:0:0 -t 2:8300 usb.img
dd if=esp of=usb.img bs=1M seek=1 conv=notrunc status=none
check_esp
printf altered >changed
mcopy -o -i usb.img@@1048576 changed ::/initrd
if check_esp; then exit 1; fi
echo ESP-INITRD-REJECTION-PASS
dd if=esp of=usb.img bs=1M seek=1 conv=notrunc status=none
check_esp
cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd vars.fd
timeout 110 qemu-system-x86_64 -machine q35,smm=on,accel=tcg -cpu max -m 1024 -nic none \
 -global driver=cfi.pflash01,property=secure,value=on \
 -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
 -drive if=pflash,format=raw,file=vars.fd -device qemu-xhci \
 -drive if=none,format=raw,readonly=on,file=usb.img,id=stick \
 -device usb-storage,drive=stick,bootindex=1 -display none -serial file:boot.log \
 -monitor none -no-reboot </dev/null || { tail -30 boot.log; exit 1; }
if grep -qi 'kernel panic' boot.log; then tail -95 boot.log; exit 1; fi
grep -F SECURE-UEFI-RAM-PASS boot.log || { tail -30 boot.log; exit 1; }
