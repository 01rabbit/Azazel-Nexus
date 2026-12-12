#!/bin/sh
# Install the prototype deception loop (tools/edge_decoy) as it runs on the
# pilot. Needs: Edge 0.2.0 at /opt/azazel/edge-core, suricata, conntrack,
# python3-paramiko, and /etc/azazel-edge/protected-flows.yaml (see the
# example). Adds no network interface (an extra interface breaks Nexus's
# activation). Run as root from the repository root.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
install -d -m 0755 /opt/azazel-edge-decoy /etc/azazel-edge-decoy /opt/azazel-lure
install -m 0644 "$here/edge-decoy-setup.sh" "$here/decoy_evidence.py" "$here/wan_front.py" \
  "$here/edge_incidents.py" /opt/azazel-edge-decoy/
install -m 0644 "$here/wan.rules" "$here/redirect_policy.yaml" "$here/suricata-wan.yaml.in" /etc/azazel-edge-decoy/
install -m 0644 "$repo/tools/lure/lure.py" /opt/azazel-lure/lure.py
for u in azazel-edge-decoy-setup.service azazel-lure-decoy.service azazel-lure-decoy-ssh.socket \
         azazel-lure-decoy-http.socket azazel-decoy-evidence.service azazel-decoy-evidence.timer \
         azazel-wan-suricata.service azazel-edge-enforce.service azazel-wan-front.socket \
         azazel-wan-front.service azazel-edge-incidents.service azazel-edge-incidents.timer; do
  install -m 0644 "$here/$u" /etc/systemd/system/
done
install -d -m 0755 /etc/systemd/system/azazel-mio-advise-watch.service.d
install -m 0644 "$here/azazel-mio-advise-watch.service.d/50-edge-incidents.conf" \
  /etc/systemd/system/azazel-mio-advise-watch.service.d/
[ -f /etc/azazel-edge/protected-flows.yaml ] || echo "edge-decoy: write /etc/azazel-edge/protected-flows.yaml first (see protected-flows.yaml.example)" >&2
systemctl daemon-reload
systemctl enable azazel-edge-decoy-setup.service azazel-lure-decoy-ssh.socket azazel-lure-decoy-http.socket \
  azazel-lure-decoy.service azazel-decoy-evidence.timer azazel-wan-suricata.service azazel-edge-enforce.service \
  azazel-wan-front.socket azazel-edge-incidents.timer
echo "edge-decoy: installed; reboot, or start azazel-edge-decoy-setup then the rest"
