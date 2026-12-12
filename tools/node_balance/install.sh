#!/bin/sh
# Prototype node balance (tools/node_balance): memory ceilings, kill order and
# CPU shares for the services this branch adds, and for the model host. The
# product's own units are rendered by Nexus and are not touched here.
set -eu
src=$(cd "$(dirname "$0")" && pwd)
for d in "$src"/*.service.d; do
  unit=$(basename "$d")
  install -d -m 0755 "/etc/systemd/system/$unit"
  install -m 0644 "$d/50-azazel-balance.conf" "/etc/systemd/system/$unit/50-azazel-balance.conf"
done
# The journal stays bounded on a node that may run for weeks.
install -d -m 0755 /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=512M\nRuntimeMaxUse=64M\n' > /etc/systemd/journald.conf.d/50-azazel-balance.conf
# Logs the deception loop writes stay bounded too.
install -m 0644 "$src/azazel-proto.logrotate" /etc/logrotate.d/azazel-proto
# Granted units that boot missed are started two minutes after boot.
install -m 0644 "$src/azazel-proto-start-granted.service" "$src/azazel-proto-start-granted.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable azazel-proto-start-granted.timer
systemctl restart systemd-journald
echo "node-balance: installed; restart the listed services to apply"
