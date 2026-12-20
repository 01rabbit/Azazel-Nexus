#!/bin/bash
# GitHub-hosted runner only. No nested virtualization, host mounts or guest NIC.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
work=$(mktemp -d "$RUNNER_TEMP/guard.XXXXXX")
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends qemu-system-x86
docker build -t guard-test -f tests/guest/os-guard/Dockerfile tests/guest/os-guard
container=$(docker create guard-test)
mkdir "$work/root"
docker export "$container" | sudo tar -xpf - -C "$work/root"
docker rm "$container"
root=$work/root
units=$root/etc/systemd/system
templates=packaging/review/os-guard
sudo rm -f "$root/.dockerenv"
sudo install -m644 tests/guest/os-guard/guard-test.target "$units/guard-test.target"
sudo ln -sfn guard-test.target "$units/default.target"
sudo install -m644 tests/guest/os-guard/guard-ssh.socket "$units/guard-ssh.socket"
sudo install -D -m644 "$templates/protected-socket.conf" "$units/guard-ssh.socket.d/protected-socket.conf"
sudo install -D -m644 "$templates/protected-socket.conf" "$units/ssh.socket.d/protected-socket.conf"
for dep in systemd-networkd.service systemd-networkd.socket; do
  sudo install -D -m644 "$templates/require-hold.conf" "$units/$dep.d/require-hold.conf"
done
sudo install -m644 tests/guest/os-guard/guard-ui.socket "$units/guard-ui.socket"
sudo install -D -m644 "$templates/require-hold.conf" "$units/guard-ui.socket.d/require-hold.conf"
sudo install -D -m644 "$templates/azazel-os-hold.service" "$units/azazel-os-hold.service"
sudo install -D -m644 "$templates/require-hold.conf" "$units/guard-probe.service.d/require-hold.conf"
sudo mkdir -p "$units/sysinit.target.wants" "$root/etc/azazel-os-guard"
sudo ln -s ../azazel-os-hold.service "$units/sysinit.target.wants/azazel-os-hold.service"
sudo cp "$root"/boot/vmlinuz-* "$work/kernel"
sudo cp "$root"/boot/initrd.img-* "$work/initrd"
sudo chmod 644 "$work/kernel" "$work/initrd"
sudo install -m644 "$templates/static.nft" "$root/etc/azazel-os-guard/static.nft"
for mode in normal broken; do
  if [[ $mode == normal ]]; then
    sudo install -m644 "$templates/hold.nft" "$root/etc/azazel-os-guard/hold.nft"
  else
    echo 'invalid syntax for fault injection' | sudo tee "$root/etc/azazel-os-guard/hold.nft"
  fi
  sudo mkfs.ext4 -q -F -d "$root" "$work/$mode.img" 3G
  sudo chown "$(id -u)" "$work/$mode.img"
  timeout 180 qemu-system-x86_64 -machine accel=tcg -cpu max,svm=off -m 1024 -smp 2 \
    -display none -serial stdio -monitor none -no-reboot -nic none -snapshot \
    -kernel "$work/kernel" -initrd "$work/initrd" \
    -drive "file=$work/$mode.img,if=virtio,format=raw" \
    -append "console=ttyS0 root=/dev/vda rw systemd.unit=guard-test.target systemd.show_status=yes systemd.log_target=console guardtest=$mode" \
    | tee "$work/$mode.log"
  grep -F "OS-GUARD-PASS-$mode" "$work/$mode.log"
done
