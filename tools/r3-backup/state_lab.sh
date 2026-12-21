#!/bin/bash
# No device arguments. Only synthetic files in the private runner namespace.
set -euo pipefail
[[ $# == 0 && $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted ]]
umask 077
ulimit -c 0
cd "$(mktemp -d /mnt/state.XXXXXXXX)"
mkdir escrow view mac tree
mount -t tmpfs -o size=64M,noswap,nodev,nosuid,noexec tmpfs escrow
n=state-${PWD##*.}
trap 'mountpoint -q view && umount view; for x in inner outer; do if [[ -f escrow/$x.active ]]; then cryptsetup close "$n-$x"; fi; done; umount escrow' EXIT
prepare() {
  test ! -e "/dev/mapper/$1-$2"
  head -c64 /dev/urandom >"escrow/$2"
  fallocate -l "$3" "$2.bin"
  cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --key-file "escrow/$2" "$2.bin"
  cryptsetup luksHeaderBackup "$2.bin" --header-backup-file "escrow/$2.header"
  cryptsetup open --test-passphrase --header "escrow/$2.header" --key-file "escrow/$2" "$2.bin"
}
open_image() {
  cryptsetup open "$3" "$n-$1" --key-file "escrow/$1" "$2"
  touch "escrow/$1.active"
}
finish() {
  cryptsetup close "$n-$1"
  unlink "escrow/$1.active"
}
prepare "$n" inner 64M
open_image inner inner.bin --type=luks2
mkdir tree/secrets
printf fake >tree/secrets/synthetic
mkfs.ext4 -q -d tree "/dev/mapper/$n-inner"
finish inner
mkdir sample
printf sample >sample/loop-proof
truncate -s 96M data.img
mkfs.ext4 -q -d sample data.img
e2fsck -fn data.img
sha256sum inner.bin data.img >escrow/objects
prepare "$n" outer 256M
open_image outer outer.bin --type=luks2
mkfs.ext4 -q "/dev/mapper/$n-outer"
mount -o nodev,noexec,nosuid "/dev/mapper/$n-outer" view
cp --sparse=never inner.bin data.img view/
sync -f view
umount view
finish outer
pin=$(sha256sum outer.bin | cut -d' ' -f1)
printf 'put outer.bin mac/sealed.partial\n' | sftp -D /usr/lib/openssh/sftp-server -b -
sync -f mac
test "$(sha256sum mac/sealed.partial | cut -d' ' -f1)" = "$pin"
ln mac/sealed.partial mac/sealed
unlink mac/sealed.partial
mkdir isolated
mv inner.bin outer.bin data.img isolated/
printf 'get mac/sealed returned.bin\n' | sftp -D /usr/lib/openssh/sftp-server -b -
test "$(sha256sum returned.bin | cut -d' ' -f1)" = "$pin"
if cryptsetup open --test-passphrase --key-file escrow/inner returned.bin; then exit 1; fi
open_image outer returned.bin --readonly
test "$(blockdev --getro "/dev/mapper/$n-outer")" = 1
mount -o ro,noload,nodev,nosuid,noexec "/dev/mapper/$n-outer" view
(cd view && sha256sum -c ../escrow/objects)
e2fsck -fn view/data.img
debugfs -R 'cat /loop-proof' view/data.img | grep -Fx sample
open_image inner view/inner.bin --readonly
test "$(blockdev --getro "/dev/mapper/$n-inner")" = 1
debugfs -R 'cat /secrets/synthetic' "/dev/mapper/$n-inner" | grep -Fx fake
finish inner
umount view
finish outer
echo 'PASS isolated protected LUKS2 and data image after SFTP return'
