#!/bin/sh
# Prototype deception loop: prepare what Azazel-Edge needs before it may
# redirect a flow, and the isolated place the decoy lives in. Root, oneshot,
# idempotent. It applies no response: Edge alone inserts and removes the
# per-source redirect rules in table inet azazel_edge.
#
#   - network namespace azdecoy: veth azdcy-h (10.255.0.1/30, host) and
#     azdcy-n (10.255.0.2/30, decoy); no default route, so the decoy reaches
#     nothing but the relay's address
#   - tc on both ends of the veth: only redirected attackers use this link,
#     so only they are slowed (rate and delay)
#   - nft table inet azazel_decoy: nothing new may come out of the decoy
#   - nft table inet azazel_edge with Edge's two chains (Edge owns the rules)
#   - the upstream Suricata configuration for the commissioned WAN
set -eu
NS=azdecoy
H=azdcy-h
N=azdcy-n
RATE=${AZAZEL_DECOY_RATE:-64kbit}
DELAY=${AZAZEL_DECOY_DELAY:-250ms}
JITTER=${AZAZEL_DECOY_JITTER:-80ms}
CONF=/etc/azazel-edge-decoy

wan_if=$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$wan_if" ] || { echo "edge-decoy-setup: no default route; upstream unknown" >&2; exit 1; }
wan_ip=$(ip -4 -o addr show dev "$wan_if" | awk '{split($4,a,"/"); print a[1]; exit}')
[ -n "$wan_ip" ] || { echo "edge-decoy-setup: upstream has no IPv4" >&2; exit 1; }

if [ ! -e /run/netns/$NS ]; then
  ip netns add $NS
fi
if ! ip link show $H >/dev/null 2>&1; then
  ip link add $H type veth peer name $N
  ip link set $N netns $NS
fi
ip addr replace 10.255.0.1/30 dev $H
ip link set $H up
ip -n $NS link set lo up
ip -n $NS addr replace 10.255.0.2/30 dev $N
ip -n $NS link set $N up
ip netns exec $NS sysctl -qw net.ipv4.ip_unprivileged_port_start=0

tc qdisc replace dev $H root netem rate "$RATE" delay "$DELAY" "$JITTER"
ip netns exec $NS tc qdisc replace dev $N root netem rate "$RATE" delay "$DELAY" "$JITTER"

nft -f - <<NFT
table inet azazel_decoy
delete table inet azazel_decoy
table inet azazel_decoy {
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "$H" ct state established,related accept
    iifname "$H" counter drop comment "the decoy starts nothing"
  }
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname "$H" counter drop
    oifname "$H" counter drop
  }
}
NFT

if ! nft list table inet azazel_edge >/dev/null 2>&1; then
  nft -f - <<NFT
table inet azazel_edge {
  chain throttle { type filter hook prerouting priority -150; policy accept; }
  chain prerouting { type nat hook prerouting priority -100; policy accept; }
}
NFT
fi

mkdir -p $CONF /var/log/azazel-wan-suricata
sed -e "s/@WAN_IF@/$wan_if/" -e "s/@WAN_IP@/$wan_ip/" $CONF/suricata-wan.yaml.in > $CONF/suricata-wan.yaml.new
mv $CONF/suricata-wan.yaml.new $CONF/suricata-wan.yaml
printf 'AZAZEL_DEFENSE_IFACE=%s\n' "$wan_if" > $CONF/edge.env
echo "edge-decoy-setup: upstream $wan_if, decoy namespace $NS ready (rate $RATE, delay $DELAY)"
