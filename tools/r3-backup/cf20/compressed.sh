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
zstd -q -3 -T1 -c <"$raw" | dd of="$dev" bs=1M conv=fsync status=none
cryptsetup close "$map"
trap - EXIT
hash() { sha256sum <"$1" | cut -d' ' -f1; }
statement() {
  printf 'fixture/v1 B1 zstd %s %s %s %s %s\n' "$size" "$packed" 67108864 "$rawpin" "$(hash "$1")"
}
rawpin=$(hash "$raw")
openssl genpkey -algorithm ED25519 -out authority/issuer
openssl pkey -in authority/issuer -pubout -out authority/pub
statement "$vault" >authority/doc
openssl pkeyutl -sign -rawin -inkey authority/issuer -in authority/doc -out authority/sig
verify() {
  [[ $(stat -c %s "$1") == "$size" ]] || return 1
  statement "$1" >check
  cmp -s authority/doc check || return 1
  openssl pkeyutl -verify -pubin -inkey authority/pub -rawin -in check -sigfile authority/sig
}
cp --reflink=never "$vault" mac/full
sync mac/full
verify mac/full
unlink "$vault"
# Restore uses only the replica and external lab authority.
cp --reflink=never mac/full work/full
sync work/full
verify work/full
cp --reflink=never work/full corrupted
printf '\000' | dd of=corrupted conv=notrunc status=none
if verify corrupted; then exit 1; fi
truncate -s "$((size-1))" corrupted
if verify corrupted; then exit 1; fi
cryptsetup open --readonly --type luks2 --key-file authority/key work/full "$map"
trap 'cryptsetup close "$map"' EXIT
[[ $(blockdev --getro "$dev") == 1 ]]
decode() {
  head -c "$1" "$dev" | zstd -q -d -M64MB -c | head -c 67108865
}
if decode "$((packed-1))" >/dev/null 2>&1; then exit 1; fi
( set -C; decode "$packed" >work/partial )
[[ $(stat -c %s work/partial) == 67108864 && $(hash work/partial) == "$rawpin" ]]
ln work/partial work/restored
cryptsetup close "$map"
trap - EXIT
cmp "$raw" work/restored
sgdisk -v work/restored | grep 'No problems found'
echo "SYNTHETIC closed=$size"
echo CF20-COMPRESSED-REPLICA-PASS
