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
for port in (22,8443,12222,18080,80,8080,9000):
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
ports=[22,8443,12222,9000]
probe(1,ports,True)
nft("-f","packaging/review/os-guard/static.nft")
probe(1,ports,False)
probe(2,[22,8443],True)
probe(1,[80,8080,18080],False)
nft("-f","packaging/review/os-guard/hold.nft")
probe(1,ports+[80,8080,18080],False)
probe(2,[22,8443],True)
# Real kernel NAT and real controller, synthetic Edge rule and verifier input.
import time
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from tools.os_guard_controller import Flow, Guard, Snapshot, boottime, epoch_policy, Unsafe
from tools.os_guard_mirror import MirroredNft, mirrored

import runpy
roles = runpy.run_path("packaging/review/os-guard/guard_watch.py")["role_check"]
assert roles(["lan"],{"lan":"protected","outside":"wan"})
assert not roles(["lan","outside"],{"lan":"protected","outside":"wan"})
assert not roles(["unknown"],{"lan":"protected"})
wan = ("outside",)
management = (22,8443)
epoch = "3" * 32
backend = MirroredNft()
def baseline(data):
    return subprocess.check_output(["unshare","-n","python3","-IB","-c", """
import sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from tools.os_guard_mirror import MirroredNft
MirroredNft._run(["-f","-"],sys.stdin.read())
print(MirroredNft().fingerprint())
"""],input=data,text=True).strip()
hold = baseline(Path("packaging/review/os-guard/hold.nft").read_text())
web = baseline(mirrored(epoch_policy(wan,management,epoch)))
flows = tuple(Flow("outside",src,dest,p,dest) for src,dest in
              [("192.0.1.2","192.0.1.1"),("2001:db8:1::2","2001:db8:1::1")] for p in (80,8080))
serial=0
approved=()
def snapshot():
    global serial
    serial+=1
    now=boottime()
    return Snapshot(epoch,serial,now,now+2_000_000_000,True,True,True,flows,approved)
guard=Guard(wan,management,epoch,snapshot,backend=backend)
guard.deploy(hold_hash=hold,web_hash=web,previous_hash=hold)
backend._run(["-f","-"],"""table inet fixture {
 chain web {
  type nat hook prerouting priority dstnat; policy accept;
  iifname "outside" tcp dport { 80, 8080 } redirect to :18080
 }
}
""")
guard.reconcile()
probe(1,[80,8080,18080],False)
approved=flows
def delivered():
    guard.reconcile()
    probe(1,[80,8080],True)
    target=listeners[3]
    target.settimeout(1)
    for _ in flows:
        conn,_=target.accept()
        conn.close()
delivered()
time.sleep(1.1)
probe(1,[80,8080],False)
delivered()
approved=()
guard.reconcile()
probe(1,[80,8080],False)
approved=flows
delivered()
guard.withdraw()
assert backend.fingerprint()==hold
probe(1,[80,8080,18080],False)
nft("delete","table","inet","fixture")
print("Web decoy delivery, kernel expiry, explicit revoke and withdrawal: PASS")

# Real EdgeReader with a synthetic v2 ledger and matching live kernel rules.
# The pinned verifier only accepts IPv4. IPv6 positive cases above test
# the OS lease engine in isolation, never claim IPv6 support in Edge.
import json, os, tempfile
from tools.os_edge_verifier import EdgeReader, Evidence, Approval, _identity
boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
tasks, approvals, rules = [], [], []
for flow in flows[:2]:
    trace = "review-" + str(flow.port)
    name, key, resource, mark = _identity(trace,flow)
    token = "azazel-edge:" + name
    tasks.append(dict(task_id=name, trace_id=trace, owner_token=token, status="active",
        action="redirect", mechanism="nft_flow_redirect", protocol="tcp", iface=flow.ingress,
        source_ip=flow.source, destination_ip=flow.original, destination_port=flow.port,
        redirect_port=18080, ct_mark=mark, resource_key=resource, flow_key=key, due_boot_id=boot,
        due_epoch=int(time.time())+60, due_boottime_ns=boottime()+60_000_000_000))
    approvals.append(Approval(name,flow))
    rules.append(f'  iifname "outside" ip saddr {flow.source} ip daddr {flow.original} tcp dport {flow.port} ct mark set {mark} redirect to :18080 comment "{token}"')
backend._run(["-f","-"],"table inet azazel_edge {\n chain prerouting {\n type nat hook prerouting priority dstnat; policy accept;\n" + "\n".join(rules) + "\n }\n}\n")
def authority():
    global serial
    serial+=1
    now=boottime()
    return Evidence(epoch,serial,now,now+3_000_000_000,True,True,True,tuple(approvals))
def clients(allowed):
    for port in (80,8080):
        subprocess.run(["nsenter","-t",sys.argv[1],"-n","python3","-IB","-c","""
import socket,sys
try:
    socket.create_connection(("192.0.1.1",int(sys.argv[1])),timeout=.20).close()
    assert sys.argv[2]=="allow"
except TimeoutError:
    assert sys.argv[2]=="deny"
""",str(port),"allow" if allowed else "deny"],check=True)
        if allowed:
            conn,_=listeners[3].accept()
            conn.close()
with tempfile.TemporaryDirectory() as tmp:
    ledger=Path(tmp)/"ledger.json"
    def write():
        ledger.write_text(json.dumps(dict(schema_version="azazel-release-ledger/v2",tasks=tasks)))
    write()
    reader=EdgeReader(ledger,os.getuid(),authority)
    signed=Guard(wan,management,epoch,reader,backend=backend)
    signed.deploy(hold_hash=hold,web_hash=web,previous_hash=hold)
    clients(False)
    signed.reconcile()
    clients(True)
    time.sleep(1.1)
    clients(False)
    signed.reconcile()
    clients(True)
    tasks[0]["status"]="released"
    write()
    try:
        signed.reconcile()
    except Unsafe:
        pass
    else:
        raise AssertionError("accepted released task")
    assert backend.fingerprint()==hold
    clients(False)
nft("delete","table","inet","azazel_edge")
print("EdgeReader v2 ownership, kernel delivery, TTL and lost ownership: PASS")

for table in ("azazel_management_boundary","azazel_management_mirror"):
    nft("delete","table","inet",table)
    probe(1,ports,False)
    probe(2,[22,8443],True)
probe(1,[80,8080,18080],False)
print("IPv4/IPv6 static management guard and independent hold: PASS")
PY
