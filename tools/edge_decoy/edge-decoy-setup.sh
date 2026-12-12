#!/bin/sh
# Prototype deception loop: prepare what Azazel-Edge needs before it may
# redirect a flow. Root, oneshot, idempotent. It applies no response: Edge
# alone inserts and removes the per-source redirect rules in inet azazel_edge.
#
# It adds no network interface. Nexus binds the host's interface inventory
# at commissioning; an extra link (a veth) makes activation refuse the node.
# The decoy is isolated by its own network namespace instead (systemd hands
# it the listening sockets; inside, it has loopback only).
#
#   - nft table inet azazel_edge with Edge's two chains (Edge owns the rules)
#   - nft table inet azazel_decoy: replies on redirected flows get skb mark
#     0x2e (never the ct mark, which Edge reserves), and the attacker's input
#     to the decoy is policed
#   - tc on the upstream egress: mark 0x2e goes to a 64 kbit/s class with
#     250 ms delay; everything else is untouched
#   - the upstream Suricata configuration for the commissioned WAN
set -eu
RATE=${AZAZEL_DECOY_RATE:-64kbit}
DELAY=${AZAZEL_DECOY_DELAY:-650ms}
JITTER=${AZAZEL_DECOY_JITTER:-120ms}
CONF=/etc/azazel-edge-decoy

wan_if=$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$wan_if" ] || { echo "edge-decoy-setup: no default route; upstream unknown" >&2; exit 1; }
wan_ip=$(ip -4 -o addr show dev "$wan_if" | awk '{split($4,a,"/"); print a[1]; exit}')
[ -n "$wan_ip" ] || { echo "edge-decoy-setup: upstream has no IPv4" >&2; exit 1; }

nft -f - <<NFT
table inet azazel_decoy
delete table inet azazel_decoy
table inet azazel_decoy {
  chain output {
    type filter hook output priority 0; policy accept;
    oifname "$wan_if" ct status dnat ct direction reply meta mark set 0x2e comment "slow the decoy's answers"
  }
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "$wan_if" ct status dnat ct direction original tcp dport { 12222, 18080 } limit rate over 8 kbytes/second drop comment "attacker to decoy, policed"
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

# Idempotent: keep an existing htb root (the users' role classes hang off it).
if ! tc qdisc show dev "$wan_if" root | grep -q "htb 1:"; then
  tc qdisc replace dev "$wan_if" root handle 1: htb default 10
fi
tc class replace dev "$wan_if" parent 1: classid 1:10 htb rate 1gbit
tc class replace dev "$wan_if" parent 1: classid 1:20 htb rate "$RATE" ceil "$RATE"
if tc qdisc show dev "$wan_if" | grep -q "netem 20:"; then
  tc qdisc change dev "$wan_if" parent 1:20 handle 20: netem delay "$DELAY" "$JITTER" distribution normal
else
  tc qdisc add dev "$wan_if" parent 1:20 handle 20: netem delay "$DELAY" "$JITTER" distribution normal
fi
tc filter replace dev "$wan_if" parent 1: protocol ip prio 1 handle 0x2e fw flowid 1:20

mkdir -p $CONF /var/log/azazel-wan-suricata
sed -e "s/@WAN_IF@/$wan_if/" -e "s/@WAN_IP@/$wan_ip/" $CONF/suricata-wan.yaml.in > $CONF/suricata-wan.yaml.new
mv $CONF/suricata-wan.yaml.new $CONF/suricata-wan.yaml
printf 'AZAZEL_DEFENSE_IFACE=%s\n' "$wan_if" > $CONF/edge.env
echo "edge-decoy-setup: upstream $wan_if ready (decoy replies: $RATE, delay $DELAY)"
