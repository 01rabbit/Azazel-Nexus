#!/bin/bash
set -euo pipefail
[[ $(uname -s) == Darwin && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
src=$(cd "$(dirname "$0")" && pwd)
cd "$(mktemp -d)"
clang -Wall -Werror "$src/claim_lab.c" -framework CoreFoundation -framework DiskArbitration -framework IOKit -o lab
pid=
mapped() {
  python3 - "$1" <<'PY'
import pathlib,plistlib,re,subprocess,sys
base=sys.argv[1]
p=pathlib.Path(base+".dmg").resolve()
rows=plistlib.loads(subprocess.check_output(["hdiutil","info","-plist"]))["images"]
row,=[i for i in rows if pathlib.Path(i["image-path"]).resolve()==p]
nodes=sorted(i["dev-entry"] for i in row["system-entities"] if "dev-entry" in i)
root,part=nodes
if not re.fullmatch("/dev/disk[0-9]+",root) or part!=root+"s1": sys.exit(1)
print(root)
PY
}
cleanup() {
  if [[ -n $pid ]]; then kill "$pid" || true; wait "$pid" || true; fi
  for f in a b; do
    if root=$(mapped "$f" 2>/dev/null); then hdiutil detach "$root"; fi
  done
}
trap cleanup EXIT
for f in a b; do
  hdiutil create -size 128m -layout MBRSPUD -fs JHFS+ -volname "Trial-$f" "$f.dmg"
  hdiutil attach -nomount "$f.dmg"
done
a=$(mapped a)
b=$(mapped b)
[[ $a != "$b" ]]
state() {
  LC_ALL=C diskutil info "$1" | awk -v expected="$2" '
    $1=="Mounted:" {n++; ok=($2==expected)}
    END {exit !(n==1 && ok)}'
}
poll() {
  for i in {1..100}; do
    kill -0 "$pid"
    if grep -qx "$1" events; then return; fi
    sleep 0.1
  done
  cat events
  exit 1
}
state "${a}s1" No
if ./lab probe "${a}s1"; then exit 1; else [[ $? == 2 ]]; fi
./lab guard "$a" >events &
pid=$!
poll REGISTERED
diskutil mount "${b}s1"
state "${b}s1" Yes
if diskutil mount "${a}s1"; then exit 1; fi
poll VETO
state "${a}s1" No
echo VETO-PASS
kill -USR1 "$pid"
poll CLAIMED
if ./lab probe "$a"; then exit 1; else [[ $? == 3 ]]; fi
poll RETAIN
state "${a}s1" No
state "${b}s1" Yes
[[ $(mapped a) == "$a" && $(mapped b) == "$b" ]]
kill -TERM "$pid"
wait "$pid"
pid=
./lab probe "$a"
diskutil mount "${a}s1"
state "${a}s1" Yes
for f in a b; do
  root=$(mapped "$f")
  hdiutil detach "$root"
done
trap - EXIT
echo CLAIM-RELEASE-PASS
