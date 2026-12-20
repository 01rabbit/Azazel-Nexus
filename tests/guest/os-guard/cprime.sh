#!/bin/bash
# Only in an empty network namespace on an Actions guest.
set -euo pipefail
test "$(ip -o link show | awk -F': ' '{print $2}')" = lo
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
unshare --net sleep 90 &
peer=$!
trap 'kill "$peer" 2>/dev/null || true' EXIT
for i in {1..50}; do
  if [[ "$(readlink /proc/$peer/ns/net)" != "$(readlink /proc/self/ns/net)" ]]; then break; fi
  sleep .05
done
test "$(readlink /proc/$peer/ns/net)" != "$(readlink /proc/self/ns/net)"
for iface in outside br0; do
  n=1
  if [[ $iface = br0 ]]; then n=2; fi
  ip link add "$iface" type veth peer name "p$n" netns "$peer"
  ip link set "$iface" up
  ip addr add "192.0.$n.1/30" dev "$iface"
  ip -6 addr add "2001:db8:$n::1/64" nodad dev "$iface"
  nsenter -t "$peer" -n ip link set "p$n" up
  nsenter -t "$peer" -n ip addr add "192.0.$n.2/30" dev "p$n"
  nsenter -t "$peer" -n ip -6 addr add "2001:db8:$n::2/64" nodad dev "p$n"
done
python3 -IB - "$peer" <<'PY'
import socket, subprocess, sys
listeners = []
for port in (22,8443,12222,18080,80,8080):
    s=socket.socket(socket.AF_INET6)
    s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0)
    s.bind(("::",port))
    s.listen(50)
    listeners.append(s)
def probe(n,ports,expected):
    subprocess.run(["nsenter","-t",sys.argv[1],"-n","python3","-IB","-c", """
import socket,sys
for host in sys.argv[1:3]:
    for port in map(int,sys.argv[4:]):
        try:
            socket.create_connection((host,port),timeout=.25).close()
            ok=True
        except TimeoutError:
            ok=False
        assert ok == (sys.argv[3]=='yes'),(host,port,ok)
""",f"192.0.{n}.1",f"2001:db8:{n}::1","yes" if expected else "no",*map(str,ports)],check=True)
def nft(*args):
    subprocess.run(["nft",*args],check=True)
ports=[22,8443,12222]
probe(1,ports,True)
nft("-f","packaging/review/os-guard/static.nft")
probe(1,ports,False)
probe(2,[22,8443],True)
probe(1,[80,8080],True)
nft("-f","packaging/review/os-guard/hold.nft")
probe(1,ports+[80,8080,18080],False)
probe(2,[22,8443],True)
for table in ("azazel_management_boundary","azazel_management_mirror"):
    nft("delete","table","inet",table)
    probe(1,ports,False)
    probe(2,[22,8443],True)
print("IPv4/IPv6 static management guard and independent hold: PASS")
PY
