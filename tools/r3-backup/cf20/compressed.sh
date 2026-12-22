#!/bin/bash
# Only invoked inside the disposable rescue CI mount and network namespaces.
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $PWD == /mnt/cf20.* ]]
[[ -f internal.img && ! -L internal.img && $(stat -c %s internal.img) == 67108864 ]]
umask 077
mkdir zip-lab
cd zip-lab
mkdir primary mac work authority
raw=../internal.img
# Compare deterministic whole streams. No plaintext archive on disk.
for kind in mixed random; do
  src=$raw
  if [[ $kind == random ]]; then
    dd if=/dev/urandom of=noise bs=1M count=64 status=none
    src=noise
  fi
  n=$(gzip -n -1 -c <"$src" | wc -c)
  x=$(xz -1 -T1 -c <"$src" | wc -c)
  z=$(zstd -q -3 -T1 -c <"$src" | wc -c)
  echo "SYNTHETIC $kind gzip=$n xz=$x zstd=$z"
  if [[ $kind == mixed ]]; then packed=$z; else ((z >= 67108864)); fi
done

helper="$SRC/vault_stream.py"
cat "$raw" | python3 -IB "$helper" count 2>counted
read -r packed streamhash <counted
rawpin=$(sha256sum <"$raw" | cut -d' ' -f1)
rawbytes=$(stat -c %s "$raw")
# Exact-size envelope, rounded up. Verify actual header offset before writing.
m=1048576
size=$(( ((packed + m - 1)/m + 16)*m ))
fits() { (( $1 >= size )); }
fits "$size"
if fits "$((size-1))"; then exit 1; fi
(( size < 67108864 ))
vault=primary/full
fallocate -l "$size" "$vault"
head -c 32 /dev/urandom >authority/key
map="cmp-$RANDOM-$$"
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --key-file authority/key "$vault"
cryptsetup open --type luks2 --key-file authority/key "$vault" "$map"
trap 'cryptsetup close "$map"' EXIT
dev=/dev/mapper/$map
(( $(blockdev --getsize64 "$dev") >= packed ))
cat "$raw" | python3 -IB "$helper" capture 2>actual | dd of="$dev" bs=1M conv=fsync status=none
cmp counted actual
cryptsetup close "$map"
trap - EXIT
hash() { sha256sum <"$1" | cut -d' ' -f1; }
[[ $(hash "$raw") == "$rawpin" ]]
printf 'r3-full/v1 1 zstd-3-T1 %s %s %s %s %s %s\n' "$size" "$packed" "$rawbytes" "$rawpin" "$(hash "$vault")" "$streamhash" >authority/doc
openssl genpkey -algorithm ED25519 -out authority/issuer
openssl pkey -in authority/issuer -pubout -out authority/pub
openssl pkeyutl -sign -rawin -inkey authority/issuer -in authority/doc -out authority/sig
unlink authority/issuer
pubpin=$(hash authority/pub)
docpin=$(hash authority/doc)
cp --reflink=never "$vault" mac/full
sync mac/full
python3 -IB "$helper" verify "$pubpin" "$docpin" 1 mac/full
unlink "$vault"
unset packed size rawpin rawbytes streamhash
cp --reflink=never mac/full work/full
sync work/full
verify() { env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin python3 -IB "$helper" verify "$1" "$2" 1 "$3"; }
verify "$pubpin" "$docpin" work/full
if python3 -IB "$helper" verify "$pubpin" "$docpin" 2 work/full 2>/dev/null; then exit 1; fi
echo CF20-GENERATION-REJECTION-PASS
if verify "$docpin" "$docpin" work/full 2>/dev/null; then exit 1; fi
if verify "$pubpin" "$pubpin" work/full 2>/dev/null; then exit 1; fi
cp authority/doc saved
printf X >>authority/doc
if verify "$pubpin" "$(hash authority/doc)" work/full 2>/dev/null; then exit 1; fi
mv saved authority/doc
cp --reflink=never work/full corrupted
printf '\000' | dd of=corrupted conv=notrunc status=none
if verify "$pubpin" "$docpin" corrupted 2>/dev/null; then exit 1; fi
truncate -s -1 corrupted
if verify "$pubpin" "$docpin" corrupted 2>/dev/null; then exit 1; fi
cryptsetup open --readonly --type luks2 --key-file authority/key work/full "$map"
trap 'cryptsetup close "$map"' EXIT
restore() { env -i PATH=/usr/bin:/usr/sbin:/bin:/sbin python3 -IB "$helper" restore "$pubpin" "$docpin" 1 work/full "$1"; }
if restore /dev/null 2>/dev/null; then exit 1; fi
test ! -e isolated
restore "$dev"
if restore "$dev" 2>/dev/null; then exit 1; fi
cryptsetup close "$map"
trap - EXIT
cmp "$raw" isolated/verified.raw
sgdisk -v isolated/verified.raw | grep 'No problems found'
echo CF20-MANIFEST-ONLY-PASS
echo CF20-COMPRESSED-REPLICA-PASS
