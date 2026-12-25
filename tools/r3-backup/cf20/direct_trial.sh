#!/bin/bash
set -euo pipefail
umask 077
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $# == 0 ]] || exit 1
export LC_ALL=C
python3 -IB "$SRC/direct_mac_test.py"
python3 -IB - <<'PY'
import base64,json,zlib,os
data=json.loads(zlib.decompress(base64.b64decode(os.environ["BLANK"])))
for name in ("store.txt","store.sig","store-public.pem","empty.gz"):
    with open(name,"xb") as f: f.write(base64.b64decode(data[name]))
PY
ssl=/usr/bin/openssl
if [[ $(uname -s) == Darwin ]]; then ssl="$(brew --prefix openssl@3)/bin/openssl"; fi
storekey=$("$ssl" pkey -pubin -in store-public.pem -outform DER | xxd -p | tr -d '\n' | cut -c25-)
storepin=$(shasum -a 256 store.txt | cut -d' ' -f1)
cp esp esp.bin
for f in acquisition.zip statement.txt provenance.txt; do
  if [[ ! -e $f ]]; then printf fixture >"$f"; fi
done
python3 -IB - <<'PY'
import shutil
with open("acquisition.img","xb") as dest, open("esp","rb") as src:
    dest.seek(1048576)
    shutil.copyfileobj(src,dest)
PY
openssl genpkey -algorithm Ed25519 -out test.key
openssl pkey -in test.key -pubout -out owner-public.pem
keyhex=$(openssl pkey -pubin -in owner-public.pem -outform DER | xxd -p | tr -d '\n' | cut -c25-)
{
  echo 'purpose: cf20-acquisition-boot/v1'
  echo "source: $GITHUB_SHA"
  echo 'run: 1'
  echo "workflow: $GITHUB_SHA"
  shasum -a 256 acquisition.zip statement.txt provenance.txt
  shasum -a 256 acquisition.img esp.bin
} >owner-statement.txt
openssl pkeyutl -sign -rawin -inkey test.key -in owner-statement.txt -out owner-statement.sig
pin=$(shasum -a 256 owner-statement.txt | cut -d' ' -f1)
compose(){
  python3 -IB "$SRC/direct_media.py" --size 1344274432 --sector 512 --limit 96 --reserve 8 --openssl "$ssl" --store-key "$storekey" --store-pin "$storepin" --key "$keyhex" --source "$GITHUB_SHA" --statement "$pin" "$@"
}
reject(){
  if compose "$@" >failure 2>&1; then exit 1; fi
  [[ ! -e combined.img && ! -e store.fs ]] || exit 1
}
ln -s esp.bin combined.img
if compose >failure 2>&1; then exit 1; fi
test -L combined.img
mv combined.img denied-link
reject --sector 4096
reject --limit 300
reject --limit 95
reject --store-key "$(printf '%064d' 0)"
reject --store-pin "$(printf '%064d' 0)"
reject --openssl /usr/bin/false
cp empty.gz valid.gz
printf x >>empty.gz
reject
mv valid.gz empty.gz
reject --statement "$(printf '%064d' 0)"
reject --key "$(printf '%064d' 0)"
reject --source "$(printf '%040d' 0)"
mv acquisition.img original.img
printf truncated >acquisition.img
reject
mv original.img acquisition.img
cp owner-statement.sig valid.sig
printf x >>owner-statement.sig
reject
cp valid.sig owner-statement.sig
printf x >>esp.bin
reject
cp esp esp.bin
# A late failure must leave no completion record. Retry only in a new workspace.
mkdir -m700 interrupted
(
  cd interrupted
  for f in acquisition.zip statement.txt provenance.txt acquisition.img esp.bin owner-public.pem owner-statement.txt owner-statement.sig store.txt store-public.pem store.sig empty.gz; do
    ln "../$f" "$f"
  done
  mkdir verified.txt
  if compose --sparse >failure 2>&1; then exit 1; fi
  test -s store.fs
  test -s combined.img
  test -d verified.txt
  grep -q FileExistsError failure
  echo LATE-STOP-PASS
)
mock_pin=$(printf '%064d' 1)
reject --identity-pin bad
if [[ $(uname -m) == x86_64 ]]; then compose --identity-pin "$mock_pin"; else compose --sparse --identity-pin "$mock_pin"; fi
test "$(sed -n '2p' placement.txt)" = "$mock_pin"
test "$(sed -n '3p' placement.txt)" = "$(head -1 verified.txt | cut -d' ' -f1)"
test "$(sed -n '4p' placement.txt)" -eq "$(wc -c <combined.img)"
python3 -IB "$SRC/placement_test.py"
if compose >failure 2>&1; then exit 1; fi
head -1 verified.txt | shasum -a 256 -c -
echo DIRECT-NEGATIVE-PASS
python3 -IB "$SRC/direct_transfer.py"
