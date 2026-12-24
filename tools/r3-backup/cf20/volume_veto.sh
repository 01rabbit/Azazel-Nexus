#!/bin/bash
set -euo pipefail
umask 077
[[ $# == 0 && $(uname -s) == Darwin ]]
src=$(cd "$(dirname "$0")" && pwd)
cd "$(mktemp -d)"
clang -Wall -Werror "$src/volume_veto.c" -framework DiskArbitration -framework CoreFoundation -o guard
if echo 00000000-0000-0000-0000-000000000000 | ./guard; then exit 1; fi
pid=
detach() {
  hdiutil info -plist | python3 -c '
import plistlib,sys,os
paths={os.path.realpath(f+".dmg") for f in ("a","b")}
if not any(os.path.realpath(i["image-path"]) in paths and any(e.get("dev-entry")==sys.argv[1] for e in i["system-entities"]) for i in plistlib.load(sys.stdin.buffer)["images"]): sys.exit(1)
' "$1" || return 1
  hdiutil detach "$1" >/dev/null
}
cleanup() {
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; fi
  for f in a b; do
    if [[ -s $f.dev ]]; then detach "$(cat "$f.dev")" || true; fi
  done
}
trap cleanup EXIT
attach() {
  local f=$1
  shift
  hdiutil attach -plist -noautoopen -nobrowse "$@" "$f.dmg" >"$f.plist"
  nodes "$f"
}
nodes() {
  plutil -extract system-entities.0.dev-entry raw -o - "$1.plist" >"$1.dev"
  [[ $(cat "$1.dev") =~ ^/dev/disk[0-9]+$ ]]
  plutil -extract system-entities.1.dev-entry raw -o - "$1.plist" >"$1.vol"
  [[ $(cat "$1.vol") == "$(cat "$1.dev")s1" ]]
}
info() {
  diskutil info -plist "$(cat "$1.vol")" | plutil -extract "$2" raw -o - -
}
for f in a b; do
  hdiutil create -size 128m -layout MBRSPUD -fs JHFS+ -volname "Trial-$f" -format UDRW "$f.dmg" >/dev/null
  attach "$f"
  info "$f" VolumeUUID >"$f.uuid"
  detach "$(cat "$f.dev")"
  : >"$f.dev"
done
if cmp -s a.uuid b.uuid; then exit 1; fi
shasum -a 256 a.dmg >pin
./guard <a.uuid >events &
pid=$!
sleep 2
grep -qx REGISTERED events
attach b
[[ $(info b Mounted) == true ]]
kill -0 "$pid"
if hdiutil attach -plist -noautoopen -nobrowse a.dmg >a.plist; then
  nodes a
  [[ $(info a Mounted) == false ]]
  detach "$(cat a.dev)"
  : >a.dev
else
  hdiutil info -plist | python3 -c '
import plistlib,sys,os
if any(os.path.realpath(i["image-path"])==os.path.realpath("a.dmg") for i in plistlib.load(sys.stdin.buffer)["images"]): sys.exit(1)'
fi
grep -qx VETO events
shasum -a 256 -c pin
echo AUTO-VETO-PASS
kill -0 "$pid"
attach a -nomount
before=$(grep -cx VETO events)
[[ $(info a Mounted) == false ]]
info a VolumeUUID | cmp - a.uuid
if diskutil mount "$(cat a.vol)" >/dev/null 2>&1; then exit 1; fi
[[ $(info a Mounted) == false && $(grep -cx VETO events) -gt $before ]]
[[ $(info b Mounted) == true ]]
kill -0 "$pid"
detach "$(cat a.dev)"
: >a.dev
shasum -a 256 -c pin
if grep -qx ERROR events; then exit 1; fi
echo TARGET-ONLY-PASS
