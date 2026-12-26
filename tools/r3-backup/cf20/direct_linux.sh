#!/bin/bash
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $PWD == /mnt/cf20.* ]]
umask 077
mkdir -m700 files container authority
printf 'capture lab' >files/demo
truncate -s 64M internal.img
sgdisk -o -n 1:2048:+16M -t 1:8300 -n 2:34816:+32M -t 2:8300 internal.img
dd if=/dev/urandom of=internal.img bs=1M seek=1 count=16 conv=notrunc status=none
mkfs.ext4 -q -F -d files -b4096 -E offset=17825792 internal.img 8192
dd if=/dev/urandom of=internal.img bs=1M seek=60 count=1 conv=notrunc status=none
sha256sum internal.img >cold.sha256

export LC_ALL=C
bash "$SRC/direct_trial.sh"
mv combined.img source.img
mv trial.disk combined.img
sha256sum -c components.sha256
mcopy -i esp ::/cf20-rescue-initrd inspect.gz
cmp inspect.gz initrd
for entry in init capture_console.py capture_writer.py; do
  gzip -dc inspect.gz | cpio -i --to-stdout "$entry" | cmp - "root/$entry"
done

features(){ dumpe2fs -h "$1" | grep '^Filesystem features:'; }
attach(){
  dev=$(losetup --find --show --partscan --sector-size 512 "$@" combined.img)
  [[ $dev =~ ^/dev/loop[0-9]+$ ]]
  sys=/sys/class/block/$(basename "$dev")
  seq=$(cat "$sys/diskseq")
  a=$dev'p1'; b=$dev'p2'
}
guard(){
  [[ $(cat "$sys/diskseq") == "$seq" && $(blockdev --getss "$dev") == 512 &&
     $(cat "$sys/loop/backing_file") == "$PWD/combined.img" ]] || return 1
  for node in "$dev" "$a" "$b"; do
    [[ -b $node ]] || continue
    [[ -z $(ls -A "/sys/class/block/$(basename "$node")/holders") ]] || return 1
    if findmnt -rn -S "$node" >/dev/null; then return 1; fi
  done
}
layout(){
  guard || return 1
  [[ $(find "$(readlink -f "$sys")" -mindepth 2 -maxdepth 2 -name partition | wc -l) == 2 ]] || return 1
  sgdisk -v "$dev" | grep -q 'No problems found' || return 1
  sfdisk -J "$dev" | python3 -IB "$SRC/check_media_layout.py" "$dev" || return 1
}
attach --read-only
trap 'if guard; then losetup -d "$dev"; fi' EXIT
udevadm settle --timeout=30
layout
sfdisk -J "$dev" >valid.json
# MV-1: retain the real valid GPT. Only simulate stale kernel information.
python3 -IB - "$SRC/check_media_layout.py" <<'PY'
import json, runpy, sys
check = runpy.run_path(sys.argv[1])["check"]
with open("valid.json") as stream:
    table = json.load(stream)["partitiontable"]
disk = table["device"]
good = {1: (disk+"p1", 2048, 2097152), 2: (disk+"p2", 2099200, 524288)}
check(table, disk, 1282*2048, good)
for i in (1, 2):
    for field in (1, 2):
        stale = list(good[i])
        stale[field] -= 1
        try:
            check(table, disk, 1282*2048, {**good, i: tuple(stale)})
        except ValueError:
            print("MV-1 STALE-KERNEL-STOP", i, field)
        else:
            raise SystemExit("stale partition accepted")
PY
for key in start size; do
  python3 -c 'import json,sys;t=json.load(open("valid.json"));t["partitiontable"]["partitions"][1][sys.argv[1]]+=1;print(json.dumps(t))' "$key" >bad.json
  if python3 -IB "$SRC/check_media_layout.py" "$dev" <bad.json; then exit 1; fi
done
layout
verify(){
  layout
  for d in "$a" "$b" "$dev"; do [[ $(blockdev --getro "$d") == 1 ]]; done
  cmp esp "$a"
  [[ $(sha256sum <esp) == "$(sha256sum <"$a")" ]]
  fsck.fat -n "$a"
  [[ $(blkid -p -s TYPE -o value "$b") == ext4 ]]
  dumpe2fs -h "$b" >header
  if grep -w needs_recovery header; then exit 1; fi
  grep -E '^Filesystem state: +clean$' header
  grep -E '^Reserved block count: +0$' header
  grep -E '^Block size: +4096$' header
  features "$b" | tee observed
  awk '{$1=$2="";sub(/^  /,"");print}' observed | cmp - "$SRC/ext4.profile"
  debugfs -R 'stat <2>' "$b" >inode
  grep -E 'Type: directory +Mode: +0700' inode
  grep -E 'User: +0 +Group: +0 ' inode
  e2fsck -fn "$b"
  blkid -p -s UUID -o value "$b" | cmp - uuid
  mount -o ro,noload,nodev,nosuid,noexec "$b" container
  python3 -c 'import os;s=os.statvfs("container");assert s.f_bavail*s.f_frsize>=160*1024**2'
  [[ $(ls -A container) == lost+found && -d container/lost+found && -z $(ls -A container/lost+found) ]]
  umount container
}
blkid -p -s UUID -o value "$b" >uuid
test -s uuid
tail -1 verified.txt | cmp - uuid
sha256sum combined.img >freeze
verify
guard
losetup -d "$dev"
udevadm settle --timeout=30
attach --read-only
udevadm settle --timeout=30
verify
guard
losetup -d "$dev"
trap - EXIT
sha256sum -c freeze
echo MP-COLD-READBACK-PASS
if [[ $(uname -m) == aarch64 ]]; then exit 0; fi
sgdisk -v combined.img | grep 'No problems found'
dd if=combined.img bs=1M skip=1 count=1024 status=none | cmp - esp
sha256sum combined.img internal.img cf20-rescue.img >initial

sha256sum <esp | cut -d' ' -f1 >esp.pin
head -c32 /dev/urandom >key
for mode in size uuid pin key deny acquire; do
  cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd vars.fd
  python3 -IB "$SRC/capture_qemu.py" "$mode" | tee "$mode.out"
  if [[ $mode == acquire ]]; then
    [[ $(grep -xc -- "CAP-CLOSED-UNSIGNED" "$mode.out") == 1 ]]
  else
    [[ $(grep -xc -- "DENIED-$mode" "$mode.out") == 1 ]]
    sha256sum -c initial
  fi
done
sha256sum -c cold.sha256
dd if=combined.img bs=1M skip=1 count=1024 status=none | cmp - esp
mkdir outer
mount -t ext4 -o loop,ro,noload,nodev,nosuid,noexec,offset=1074790400,sizelimit=268435456 combined.img outer
trap 'umount outer' EXIT
test -f outer/pending-1/AWAITING_SIGNATURE
test ! -e outer/pending-1/FAILED
cp outer/pending-1/unsigned.txt authority/doc
cp --reflink=never outer/pending-1/full.luks copy
sync copy
umount outer
trap - EXIT
doc=$(sha256sum <authority/doc | cut -d' ' -f1)
test "$(cat DOCUMENT.receipt)" = "$doc"
test "$(cat RAW.receipt)" = "$(sha256sum <internal.img | cut -d' ' -f1)"
test "$(cat RAW.receipt)" = "$(cut -d' ' -f7 authority/doc)"
echo CAP-CONSOLE-RECEIPT-PASS
openssl genpkey -algorithm ED25519 -out issuer
openssl pkey -in issuer -pubout -out authority/pub
openssl pkeyutl -sign -rawin -inkey issuer -in authority/doc -out authority/sig
pub=$(sha256sum <authority/pub | cut -d' ' -f1)
python3 -IB "$SRC/vault_stream.py" verify "$pub" "$doc" 1 copy
python3 -IB "$SRC/sparse_lab.py" capture
sha256sum independent/pending.ext4 >sparse.pin
reader=$(losetup --read-only --show --find --offset 1074790400 --sizelimit 268435456 combined.img)
trap 'losetup -d "$reader"' EXIT
python3 -IB "$SRC/replica_lab.py" "$(command -v debugfs)" "$reader" "$doc" 268435456 67108864 1 loop
losetup -d "$reader"
trap - EXIT
cmp copy incoming/full.luks
cmp authority/doc incoming/unsigned.txt
echo CAP-EXT4-EXPORT-PASS
mv incoming control
# No primary, control copy, original source, or signing key in recovery workspace.
primary=$PWD
name="r3-capture-${primary##*.}"
[[ $name =~ ^r3-capture-[a-zA-Z0-9]+$ ]]
work=$(mktemp -d /mnt/replica.XXXXXXXX)
raw_pin=$(cat RAW.receipt)
transport=$(cut -d" " -f1 sparse.pin)
mv independent authority key sparse.pin "$work/"
cd "$work"
# Private mount namespace. Even root cannot read through the old paths.
mount -t tmpfs -o ro,size=1m,nodev,noexec,nosuid tmpfs "$primary"
mountpoint -q "$primary"
for item in combined.img source.img copy control issuer internal.img; do
  test ! -e "$primary/$item"
done
echo PRIMARY-HIDDEN-PASS
reader=$(losetup --read-only --show --find independent/pending.ext4)
trap 'losetup -d "$reader"' EXIT
[[ $(blockdev --getro "$reader") == 1 ]]
[[ $(blockdev --getsize64 "$reader") == 268435456 ]]
python3 -IB "$SRC/replica_lab.py" "$(command -v debugfs)" "$reader" "$doc" 268435456 67108864 1 sparse
mkdir -m700 virtual
(
  cd virtual
  python3 -IB - "$SRC" "$reader" "$transport" "$doc" "$raw_pin" <<'PY'
from pathlib import Path
import sys
from unittest.mock import patch
sys.path.insert(0,sys.argv[1])
import virtio_import as v
_,_,path,pin,doc,raw_hash=sys.argv
args=[path,268435456,pin,doc,67108864,raw_hash,"1",268435456]
def reject(fn,*args):
    try: fn(*args)
    except ValueError: return
    raise AssertionError("unexpected acceptance")
reject(v.main,*map(str,args))
reject(v.ingest,*args)
# Only replace the transport type. Real kernel checks and reads on the ro loop.
with patch.object(v,"virtio",return_value=None):
    for i,bad in ((1,268435968),(2,"0"*64),(3,"0"*64),(5,"0"*64)):
        denied=list(args)
        denied[i]=bad
        reject(v.ingest,*denied)
        assert not Path("incoming").exists()
    v.ingest(*args)
PY
  cmp incoming/full.luks ../incoming/full.luks
  cmp incoming/unsigned.txt ../incoming/unsigned.txt
)
losetup -d "$reader"
trap - EXIT
sha256sum -c sparse.pin
test -s incoming/reader.txt
python3 -IB "$SRC/vault_stream.py" verify "$pub" "$doc" 1 incoming/full.luks
echo SPARSE-EXT4-EXPORT-PASS
mkdir -m700 offline
(
  cd offline
  if python3 -IB "$SRC/offline_replica.py" extract "$doc" 1 67108864 "$doc" "$work/independent/pending.ext4" "$transport" 268435456 2>/dev/null; then exit 1; fi
  test ! -e incoming
  python3 -IB "$SRC/offline_replica.py" extract "$doc" 1 67108864 "$raw_pin" "$work/independent/pending.ext4" "$transport" 268435456
  cmp incoming/full.luks ../incoming/full.luks
  cmp incoming/unsigned.txt ../authority/doc
)
python3 -IB - "$SRC" "$pub" "$doc" "$raw_pin" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import detached_check as check
# A prefilled credential must not be accepted. Only synthetic bytes enter this PTY.
import os, pty, select, termios, time
pid,fd=pty.fork()
if pid==0:
    attrs=termios.tcgetattr(0)
    attrs[3] &= ~termios.ECHO
    termios.tcsetattr(0,termios.TCSANOW,attrs)
    os.write(1,b"ready")
    if not select.select([0],[],[],10)[0]:
        os._exit(3)
    os._exit(0 if check.unlock_key()==bytes.fromhex("ab"*32) else 4)
assert select.select([fd],[],[],10)[0] and os.read(fd,5)==b"ready"
os.write(fd,b"00"*32+b"\n")
output=b""
end=time.monotonic()+10
while b"hidden): " not in output:
    assert time.monotonic()<end and select.select([fd],[],[],10)[0]
    output+=os.read(fd,1024)
assert b"00"*32 not in output
os.write(fd,b"ab"*32+b"\n")
assert os.waitpid(pid,0)[1]==0
os.close(fd)
print("STALE-INPUT-REJECTED")
_,_,pub,doc,raw=sys.argv
def forbidden():
    raise RuntimeError("asked for key before receipt check")
try:
    check.run(pub,doc,"1","67108864","0"*64,forbidden)
except ValueError:
    assert not Path("detached-check").exists()
else:
    raise AssertionError("wrong receipt accepted")
def cancelled():
    raise EOFError()
for supplier, error in ((cancelled, EOFError), (lambda: b"x",ValueError),
                        (lambda: bytes(32),check.subprocess.CalledProcessError)):
    try:
        check.run(pub,doc,"1","67108864",raw,supplier)
    except error:
        assert not Path("detached-check").exists()
    else:
        raise AssertionError("invalid unlock accepted")
check.run(pub,doc,"1","67108864",raw,lambda:Path("key").read_bytes())
try:
    check.run(pub,doc,"1","67108864",raw,forbidden)
except ValueError:
    pass
else:
    raise AssertionError("prior result reused")
assert Path("detached-check/verified.txt").read_text().split()[2:4]==[doc,raw]
assert not Path("isolated").exists()
PY
cp --reflink=never incoming/full.luks returned
python3 -IB "$SRC/vault_stream.py" verify "$pub" "$doc" 1 returned
cryptsetup open --readonly --type luks2 --key-file key returned "$name"
trap 'cryptsetup close "$name"' EXIT
python3 -IB "$SRC/offline_replica.py" stream "$doc" 1 67108864 "$raw_pin" "$pub" "/dev/mapper/$name"
if python3 -IB "$SRC/offline_replica.py" stream "$doc" 1 67108864 "$doc" "$pub" "/dev/mapper/$name" 2>/dev/null; then exit 1; fi
python3 -IB "$SRC/stream_check_lab.py" "$pub" "$doc" 1 returned "/dev/mapper/$name"
python3 -IB "$SRC/vault_stream.py" restore "$pub" "$doc" 1 returned "/dev/mapper/$name"
cryptsetup close "$name"
trap - EXIT
echo SPARSE-DETACHED-RESTORE-PASS
umount "$primary"
cd "$primary"
cmp internal.img "$work/isolated/verified.raw"
sgdisk -v "$work/isolated/verified.raw" | grep 'No problems found'
sha256sum -c components.sha256
echo CAP-GUEST-REPLICA-RESTORE-PASS
