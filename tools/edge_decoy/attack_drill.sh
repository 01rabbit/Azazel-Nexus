#!/bin/sh
# Attack drill for the prototype deception loop, run from an upstream host
# (not from a protected management address: Edge refuses to redirect those).
#   sh attack_drill.sh <gateway-upstream-address>
# 1. before: the ordinary page and the real ssh banner
# 2. a TCP connect scan (Suricata marks the source, then alerts on 22 / 80)
# 3. after: Edge's redirect sends the same ports to the decoy
# Exit status 0 when both ssh and web landed on the decoy after the scan.
set -u
gw=${1:?usage: attack_drill.sh <gateway-address>}
banner() { nc -w 4 "$gw" 22 </dev/null 2>/dev/null | head -1 | tr -d '\r'; }
page() { curl -s -m 6 "http://$gw/" | sed -n 's:.*<title>\(.*\)</title>.*:\1:p'; }
echo "before: ssh=[$(banner)] web=[$(page)]"
nmap -sT -T4 -Pn --top-ports 200 "$gw" >/dev/null 2>&1 || { echo "nmap failed"; exit 2; }
ok=1
for i in 1 2 3 4 5 6; do
  sleep 3
  s=$(banner); w=$(page)
  case "$s" in *Ubuntu*) sd=1 ;; *) sd=0 ;; esac
  case "$w" in *"Router Admin"*) wd=1 ;; *) wd=0 ;; esac
  if [ $sd = 1 ] && [ $wd = 1 ]; then ok=0; break; fi
done
echo "after:  ssh=[$s] web=[$w]"
[ $ok = 0 ] && echo "drill: redirected to the decoy" || echo "drill: NOT redirected"
exit $ok
