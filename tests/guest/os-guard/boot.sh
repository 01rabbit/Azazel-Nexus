#!/bin/bash
# GitHub-hosted runner only. No nested virtualization, host mounts or guest NIC.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
work=$(mktemp -d "$RUNNER_TEMP/guard.XXXXXX")
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends qemu-system-x86
docker build -t guard-test -f tests/guest/os-guard/Dockerfile tests/guest/os-guard
container=$(docker create guard-test)
sudo install -d -o root -g root -m0755 "$work/root"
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
sudo python3 -IB packaging/os_guard_image.py "$root"
sudo python3 -IB packaging/os_guard_image.py "$root"
# The synthetic SSH client has exactly one approved bridge member.
echo '{"guest0":"protected"}' | sudo tee "$root/etc/azazel-os-guard/roles.json" >/dev/null
sudo install -D -m644 packaging/os_guard_image.py "$root/opt/os_guard_image.py"
sudo cp -r packaging/review "$root/opt/"
sudo install -m644 tests/guest/os-guard/guard-ui.socket "$units/guard-ui.socket"
sudo install -D -m644 "$templates/require-hold.conf" "$units/guard-ui.socket.d/require-hold.conf"
sudo install -D -m644 "$templates/require-hold.conf" "$units/guard-probe.service.d/require-hold.conf"
sudo mkdir -p "$units/sysinit.target.wants" "$root/etc/azazel-os-guard"
sudo cp "$root"/boot/vmlinuz-* "$work/kernel"
sudo cp "$root"/boot/initrd.img-* "$work/initrd"
sudo chmod 644 "$work/kernel" "$work/initrd"
PROFILE=${PROFILE:-control}
accel=tcg
cpus=2
case "$PROFILE" in
  control) ;;
  single) cpus=1 ;;
  delayed)
    sudo mv "$root/usr/sbin/nft" "$root/usr/sbin/nft.real"
    sudo tee "$root/usr/sbin/nft" >/dev/null <<'EOF'
#!/bin/sh
if [ "$1" = -f ] && [ "$2" = - ] && (set -C; : >/dev/shm/wg-first) 2>/dev/null; then
  echo WG-B1-delay-injected >&2
  exec /usr/bin/python3 -IB -c 'import os, time
time.sleep(2.4)
os.execv("/usr/sbin/nft.real", ["nft", "-f", "-"])'
fi
exec /usr/sbin/nft.real "$@"
EOF
    sudo chmod 0755 "$root/usr/sbin/nft" ;;
  pressure|combined|serial)
    if [[ $PROFILE == combined ]]; then cpus=1; fi
    if [[ $PROFILE == serial ]]; then cpus=2; accel=tcg,thread=single; fi
    sudo install -m644 tests/guest/os-guard/pressure.service "$units/pressure.service"
    sudo ln -s ../pressure.service "$units/sysinit.target.wants/pressure.service" ;;
  *) exit 2 ;;
esac
forward=
case "$PROFILE" in
  combined|serial|delayed) forward=systemd.journald.forward_to_console=1 ;;
esac
for mode in normal broken tampered; do
  if [[ $mode == broken ]]; then
    # Keep the templates pinned. Inject only after verification, at nft's stdin.
    sudo mv "$root/usr/sbin/nft" "$root/usr/sbin/nft.before-fault"
    sudo tee "$root/usr/sbin/nft" >/dev/null <<'EOF'
#!/bin/sh
if [ "$1" = -f ] && [ "$2" = - ]; then
  { cat; echo 'invalid syntax for fault injection'; } | /usr/sbin/nft.before-fault "$@"
  exit $?
fi
exec /usr/sbin/nft.before-fault "$@"
EOF
    sudo chmod 0755 "$root/usr/sbin/nft"
  elif [[ $mode == tampered ]]; then
    sudo mv "$root/usr/sbin/nft.before-fault" "$root/usr/sbin/nft"
    echo 'invalid syntax for fault injection' | sudo tee "$root/etc/azazel-os-guard/hold.nft"
  fi
  sudo mkfs.ext4 -q -F -d "$root" "$work/$mode.img" 3G
  sudo chown "$(id -u)" "$work/$mode.img"
  timeout 180 qemu-system-x86_64 -accel "$accel" -cpu max,svm=off -m 1024 -smp "$cpus" \
    -display none -serial stdio -monitor none -no-reboot -nic none -snapshot \
    -kernel "$work/kernel" -initrd "$work/initrd" \
    -drive "file=$work/$mode.img,if=virtio,format=raw" \
    -append "console=ttyS0 root=/dev/vda rw systemd.unit=guard-test.target systemd.show_status=yes systemd.log_target=console $forward guardtest=$mode" \
    | tee "$work/$mode.log"
  if [[ $mode == normal ]]; then
    grep -F GUEST-SSH-AUTHENTICATED "$work/$mode.log"
    if [[ $PROFILE == delayed ]]; then
      grep -F WG-B1-delay-injected "$work/$mode.log"
    fi
  fi
  grep -F "OS-GUARD-PASS-$mode" "$work/$mode.log"
done
