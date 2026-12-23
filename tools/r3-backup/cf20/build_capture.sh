#!/bin/bash
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $PWD == /mnt/cf20.* ]]
umask 077
pkg=$(apt-cache depends linux-image-virtual | awk '/Depends: linux-image-[0-9].*generic$/ {print $2; exit}')
release=${pkg#linux-image-}
[[ $release =~ ^[0-9].*-generic$ ]]
apt-get download "$pkg" "linux-modules-$release" "linux-modules-extra-$release" shim-signed grub-efi-amd64-signed
sha256sum *.deb >packages.sha256
for deb in *.deb; do dpkg-deb -x "$deb" tree; done
shim=$(find tree/usr/lib/shim -type f -name 'shimx64.efi.signed*' | sort | head -1)
grub=tree/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed
kernel=tree/boot/vmlinuz-$release
for f in "$shim" "$grub" "$kernel"; do test -s "$f"; sbverify --list "$f" | grep -F 'signature 1'; done
mkdir -p root/usr/lib root/{bin,sbin,etc,dev,proc,sys,tmp,run,usr/bin,vault,capture,stage,lib/modules}
mknod root/dev/console c 5 1
ln -s busybox root/bin/head
cp "$SRC/vault_stream.py" "$SRC/capture_console.py" "$SRC/capture_writer.py" root/
cp "$SRC/capture_init" root/init
ln -s /proc/self/mounts root/etc/mtab
chmod 755 root/init
cp /bin/busybox root/bin/
for cmd in mount umount grep cat wc od tail tr cut readlink stty stat sleep sha256sum poweroff; do ln -s busybox root/bin/$cmd; done
copybin() {
  cp -L "$1" "root/$2"
  ldd "$1" | awk '/=> \// {print $3} /^\s*\// {print $1} $1 ~ /^\// {print $1}' | sort -u | while read -r lib; do
    cp --parents -L "$lib" root/
  done
}
for cmd in modprobe blockdev losetup cryptsetup zstd openssl findmnt blkid; do copybin "$(command -v "$cmd")" "sbin/$cmd"; done
copybin /usr/bin/python3 usr/bin/python3
py=$(/usr/bin/python3 -c 'import sys;print("python%d.%d"%sys.version_info[:2])')
cp -a "/usr/lib/$py" root/usr/lib/
for f in /usr/lib/$py/lib-dynload/{_hashlib,_sha2,_bz2,_lzma,zlib}*.so; do
  test -f "$f" || continue
  copybin "$f" "${f#/}"
done
mkdir -p root/lib/modules/"$release"
# Debian/Ubuntu may place modules in either merged-usr layout.
if [[ ! -e tree/lib/modules ]]; then mkdir -p tree/lib; ln -s ../usr/lib/modules tree/lib/modules; fi
depmod -b tree "$release"
for m in virtio_pci virtio_rng ahci sd_mod nvme xhci_pci usb_storage uas usbhid hid_generic atkbd i8042 virtio_blk loop dm_mod dm_crypt xts aesni_intel ext4 crc32c_generic crc32c_intel hid_generic hid_multitouch; do
  modprobe -d "$PWD/tree" -S "$release" --show-depends "$m" >deps || { echo "unavailable module $m"; continue; }
  while read -r action path args; do
    [[ $action == insmod ]] || continue
    dst="root/lib/modules/$release/${path#*/modules/$release/}"
    install -D -m644 "$path" "$dst"
  done <deps
done
cp -L tree/lib/modules/"$release"/modules.{builtin,builtin.modinfo,order} root/lib/modules/"$release"/
depmod -b root "$release"
(cd root && find . -print0 | cpio --null -o -H newc | gzip -1) >initrd
cat >grub.cfg <<'CFG'
search --no-floppy --file --set=root /cf20-rescue-kernel
linux /cf20-rescue-kernel console=ttyS0 console=tty0 rdinit=/init loglevel=7 panic=0
initrd /cf20-rescue-initrd
boot
CFG
truncate -s 1G esp
mkfs.vfat -F32 -n R3RESCUE esp
mmd -i esp ::/EFI ::/EFI/BOOT ::/EFI/ubuntu ::/boot ::/boot/grub
mcopy -i esp "$shim" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i esp "$grub" ::/EFI/BOOT/grubx64.efi
mcopy -i esp "$kernel" ::/cf20-rescue-kernel
mcopy -i esp initrd ::/cf20-rescue-initrd
for dir in EFI/BOOT EFI/ubuntu boot/grub; do mcopy -i esp grub.cfg ::/$dir/; done
fsck.fat -n esp
truncate -s 1026M cf20-rescue.img
sgdisk -o -n 1:2048:+1G -t 1:ef00 cf20-rescue.img
dd if=esp of=cf20-rescue.img bs=1M seek=1 conv=notrunc status=none
sgdisk -v cf20-rescue.img | grep 'No problems found'
sha256sum cf20-rescue.img esp initrd "$kernel" "$shim" "$grub" >components.sha256
gzip -1 -c cf20-rescue.img >cf20-rescue.img.gz
printf 'purpose: cf20-acquisition-review/v1\nsource: %s\nrun: %s\n' "$GITHUB_SHA" "$GITHUB_RUN_ID" >statement.txt
sha256sum cf20-rescue.img.gz components.sha256 packages.sha256 >>statement.txt
openssl genpkey -algorithm ED25519 -out ephemeral
openssl pkey -in ephemeral -pubout -out test-public.pem
openssl pkeyutl -sign -rawin -inkey ephemeral -in statement.txt -out test.sig
unlink ephemeral
verify() {
  openssl pkeyutl -verify -rawin -pubin -inkey test-public.pem -in "$1" -sigfile test.sig
}
verify statement.txt
sed 's/review/altered/' statement.txt >wrong
if verify wrong; then exit 1; fi
tail -3 statement.txt | sha256sum -c -
sha256sum -c components.sha256
gzip -dc cf20-rescue.img.gz | cmp - cf20-rescue.img
printf altered >changed
cp --sparse=always cf20-rescue.img broken.img
mcopy -o -i broken.img@@1048576 changed ::/cf20-rescue-initrd
if cmp -s broken.img cf20-rescue.img; then exit 1; fi
# Verify only regular fixture files. No physical target.
dd if=cf20-rescue.img bs=1M skip=1 count=1024 status=none | cmp - esp
for item in EFI/BOOT/BOOTX64.EFI EFI/BOOT/grubx64.efi cf20-rescue-kernel cf20-rescue-initrd boot/grub/grub.cfg; do
  mdir -i esp "::/$item" >/dev/null
done
echo CF20-ESP-ROUNDTRIP-PASS
echo CF20-IMAGE-CHECKED
