#!/bin/sh
# Runs only inside an ephemeral QEMU guest. The peer is a local netns.
set -eu
test "$(ls /sys/class/net | sort | xargs)" = "br0 lo"
ip netns add protected
ip link add client0 type veth peer name guest0
ip link set client0 netns protected
ip link set guest0 master br0
ip link set guest0 up
ip addr add 192.0.2.1/30 dev br0
ip -n protected addr add 192.0.2.2/30 dev client0
ip -n protected link set client0 up
ip -n protected link set lo up
umask 077
ssh-keygen -q -t ed25519 -N '' -f /run/guest-client
install -d -m 700 -o guestcheck -g guestcheck /home/guestcheck/.ssh
install -m 600 -o guestcheck -g guestcheck /run/guest-client.pub /home/guestcheck/.ssh/authorized_keys
printf '192.0.2.1 ' >/run/known-hosts
cat /etc/ssh/ssh_host_ed25519_key.pub >>/run/known-hosts
peer() {
    ip netns exec protected ssh -F /dev/null -i /run/guest-client \
        -o BatchMode=yes -o ConnectTimeout=15 -o IdentitiesOnly=yes \
        -o UserKnownHostsFile=/run/known-hosts -o StrictHostKeyChecking=yes \
        -o HostKeyAlgorithms=ssh-ed25519 -o PasswordAuthentication=no "$@"
}
dest=guestcheck@192.0.2.1
peer -M -S /run/check-control -fN "$dest"
peer -S /run/check-control -O check "$dest"
test "$(peer -S /run/check-control "$dest" id -un)" = guestcheck
echo GUEST-SSH-AUTHENTICATED
nft -f - <<'EOF'
delete table inet azazel_management_boundary
delete table inet azazel_management_mirror
EOF
peer -S /run/check-control -O check "$dest"
test "$(peer -S /run/check-control "$dest" id -un)" = guestcheck
test "$(peer -S none "$dest" id -un)" = guestcheck
echo GUEST-SSH-EXISTING-AND-FRESH
for i in $(seq 1 80); do
    if nft list table inet azazel_management_mirror >/dev/null 2>&1; then break; fi
    sleep .1
done
for table in azazel_management_boundary azazel_management_mirror; do
    nft -s -n list table inet "$table" >/run/installed
    unshare -n sh -ec 'nft -f /etc/azazel-os-guard/hold.nft; nft -s -n list table inet "$1"' sh "$table" >/run/reference
    cmp /run/reference /run/installed
done
echo GUEST-LEASE-LOSS-HOLD-RESTORED
peer -S /run/check-control -O exit "$dest"
