#!/bin/bash
set -euo pipefail
umask 077
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $# == 0 ]] || exit 1
export LC_ALL=C
cp esp esp.bin
openssl genpkey -algorithm Ed25519 -out test.key
openssl pkey -in test.key -pubout -out owner-public.pem
keyhex=$(openssl pkey -pubin -in owner-public.pem -outform DER | xxd -p | tr -d '\n' | cut -c25-)
{
  echo 'purpose: cf20-acquisition-boot/v1'
  echo "source: $GITHUB_SHA"
  echo 'run: 1'
  echo "workflow: $GITHUB_SHA"
  for f in acquisition.zip statement.txt provenance.txt acquisition.img; do
    printf '%064d  %s\n' 0 "$f"
  done
  shasum -a 256 esp.bin
} >owner-statement.txt
openssl pkeyutl -sign -rawin -inkey test.key -in owner-statement.txt -out owner-statement.sig
pin=$(shasum -a 256 owner-statement.txt | cut -d' ' -f1)
compose(){
  python3 -IB "$SRC/direct_media.py" --size 1344274432 --sector 512 --limit 96 --reserve 8 --key "$keyhex" --source "$GITHUB_SHA" --statement "$pin" "$@"
}
reject(){
  if compose "$@" >failure 2>&1; then exit 1; fi
  [[ ! -e combined.img && ! -e store.fs ]] || exit 1
}
reject --sector 4096
reject --limit 300
reject --statement "$(printf '%064d' 0)"
reject --key "$(printf '%064d' 0)"
reject --source "$(printf '%040d' 0)"
cp owner-statement.sig valid.sig
printf x >>owner-statement.sig
reject
cp valid.sig owner-statement.sig
printf x >>esp.bin
reject
cp esp esp.bin
compose
if compose >failure 2>&1; then exit 1; fi
head -1 verified.txt | shasum -a 256 -c -
echo DIRECT-NEGATIVE-PASS
