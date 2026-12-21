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
sudo env GUARD_SYNTHETIC=1 python3 -IB review/r3-wan/fixture.py "$root"
# The synthetic SSH client has exactly one approved bridge member.
sudo install -D -m644 packaging/os_guard_image.py "$root/opt/os_guard_image.py"
sudo cp -r packaging/review "$root/opt/"
sudo install -m644 tests/guest/os-guard/guard-ui.socket "$units/guard-ui.socket"
sudo install -D -m644 "$templates/require-hold.conf" "$units/guard-ui.socket.d/require-hold.conf"
sudo install -D -m644 "$templates/require-hold.conf" "$units/guard-probe.service.d/require-hold.conf"
sudo mkdir -p "$units/sysinit.target.wants" "$root/etc/azazel-os-guard"
sudo cp "$root"/boot/vmlinuz-* "$work/kernel"
sudo cp "$root"/boot/initrd.img-* "$work/initrd"
sudo chmod 644 "$work/kernel" "$work/initrd"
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
    sudo install -m644 review/r3-wan/pressure.service "$units/pressure.service"
    sudo ln -s ../pressure.service "$units/sysinit.target.wants/pressure.service" ;;
  *) exit 2 ;;
esac
forward=
case "$PROFILE" in
  combined|serial|delayed) forward=systemd.journald.forward_to_console=1 ;;
esac
failed=0
for attempt in normal repeat2 repeat3 repeat4 broken; do

  mode=$attempt
  if [[ $attempt == repeat* ]]; then mode=normal; fi
  if [[ $mode == broken ]]; then
    echo 'invalid syntax for fault injection' | sudo tee "$root/etc/azazel-os-guard/hold.nft"
  fi
  if [[ $attempt != repeat* ]]; then
  sudo mkfs.ext4 -q -F -d "$root" "$work/$mode.img" 3G
  sudo chown "$(id -u)" "$work/$mode.img"
  boot="$work/$mode.img"
  if [[ $mode == normal ]]; then
    chmod 0400 "$boot"
    python3 -IB review/r3-wan/cold.py "$work"
    boot="$work/trial.img"
    e2fsck -fn "$boot"
  fi
  fi
  echo "isolated attempt: $attempt"
  if ! timeout 240 qemu-system-x86_64 -accel "$accel" -cpu max,svm=off -m 1024 -smp "$cpus" \
    -display none -serial stdio -monitor none -no-reboot -nic none -snapshot \
    -kernel "$work/kernel" -initrd "$work/initrd" \
    -drive "file=$boot,if=virtio,format=raw" \
    -append "console=ttyS0 root=/dev/vda rw systemd.unit=guard-test.target systemd.show_status=yes systemd.log_target=console $forward guardtest=$mode" \
    >"$work/$attempt.log" 2>&1; then
    tail -120 "$work/$attempt.log"
    echo "guest process failure $attempt"
    failed=1
    continue
  fi
  if ! grep -Fq "OS-GUARD-PASS-$mode" "$work/$attempt.log"; then
    tail -220 "$work/$attempt.log"
  fi
  grep -E 'GUARD-FAILURE|hold.service:|guard_watch.py|Traceback|[Ee]rror:|TimeoutExpired|Exception:|WG-B1|guest process failure|bridge.service:|GUEST-SSH-AUTHENTICATED' "$work/$attempt.log" || true
  if [[ $mode == normal ]]; then
    grep -Fq GUEST-SSH-AUTHENTICATED "$work/$attempt.log" || failed=1
    if [[ $PROFILE == delayed ]]; then
      grep -Fq WG-B1-delay-injected "$work/$attempt.log" || failed=1
    fi
    cmp "$work/normal.img" "$work/cold.img"
    cmp "$work/cold.img" "$work/trial.img"
    grep -F BRIDGE-ROLE-PASS "$work/$attempt.log" || failed=1
    grep -F SSH-EFFECTIVE-DEPENDENCIES-PASS "$work/$attempt.log" || failed=1
  fi
  grep -F "LEGACY-ENFORCER-HELD" "$work/$attempt.log" || failed=1
  grep -F "OS-GUARD-PASS-$mode" "$work/$attempt.log" || failed=1
done
exit "$failed"
