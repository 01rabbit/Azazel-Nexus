#!/bin/sh
# Attack drill for the prototype deception loop, run from an upstream host
# (not from a protected management address: Edge refuses to redirect those).
#   sh attack_drill.sh <gateway-upstream-address> [scan|brute]
# scan : a TCP connect scan; Suricata marks the source, then alerts when it
#        reaches 22 / 80; Edge redirects those ports to the decoy.
# brute: eight new SSH connections within a minute (brute force); Edge
#        redirects 22 to the decoy.
# The decoy shows the host's own ssh banner, so the drill tells them apart by
# the host key (the decoy has its own) and the web page title.
# Exit status 0 when the redirect was seen.
set -u
gw=${1:?usage: attack_drill.sh <gateway-address> [scan|brute]}
mode=${2:-scan}
key() { ssh-keyscan -T 4 -t ecdsa "$gw" 2>/dev/null | grep -v '^#' | awk '{print $3}' | shasum | cut -c1-12; }
page() { curl -s -m 6 "http://$gw/" | sed -n 's:.*<title>\(.*\)</title>.*:\1:p'; }
k0=$(key); w0=$(page)
echo "before: hostkey=[$k0] web=[$w0]"
if [ "$mode" = brute ]; then
  i=0; while [ $i -lt 8 ]; do nc -w 2 "$gw" 22 </dev/null >/dev/null 2>&1; i=$((i+1)); done
else
  nmap -sT -T4 -Pn --top-ports 200 "$gw" >/dev/null 2>&1 || { echo "nmap failed"; exit 2; }
fi
ok=1
for i in 1 2 3 4 5 6; do
  sleep 3
  k=$(key); w=$(page)
  sd=0; [ -n "$k" ] && [ "$k" != "$k0" ] && sd=1
  wd=0; case "$w" in *"Router Admin"*) wd=1 ;; esac
  if [ "$mode" = brute ] && [ $sd = 1 ]; then ok=0; break; fi
  if [ "$mode" = scan ] && [ $sd = 1 ] && [ $wd = 1 ]; then ok=0; break; fi
done
echo "after:  hostkey=[$k] web=[$w]"
[ $ok = 0 ] && echo "drill($mode): redirected to the decoy" || echo "drill($mode): NOT redirected"
exit $ok
