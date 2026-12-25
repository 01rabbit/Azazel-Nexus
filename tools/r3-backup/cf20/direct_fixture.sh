#!/bin/bash
set -euo pipefail
umask 077
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $# == 0 ]] || exit 1
python3 -IB "$SRC/direct_media.py" --builder --size 1344274432 --sector 512 --limit 96 --reserve 8
mkdir short-tail
(
  cd short-tail
  python3 -IB "$SRC/direct_media.py" --builder --size $((1344274432 + 1048576)) --sector 512 --limit 96 --reserve 8
  test "$(sed -n '4p' store.txt)" = 268435456
  test "$(wc -c <store.fs)" -eq 268435456
  /usr/sbin/e2fsck -fn store.fs
  echo SHORT-TAIL-PASS
)
openssl genpkey -algorithm Ed25519 -out disposable.key
openssl pkey -in disposable.key -pubout -out store-public.pem
openssl pkeyutl -sign -rawin -inkey disposable.key -in store.txt -out store.sig
python3 -IB - <<'PY'
import base64,json,zlib,pathlib,os
data={k:base64.b64encode(pathlib.Path(k).read_bytes()).decode() for k in ("store.txt","store.sig","store-public.pem","empty.gz")}
blob=base64.b64encode(zlib.compress(json.dumps(data).encode(),9)).decode()
if len(blob)>110000: raise SystemExit("fixture exceeds job output limit")
with open(os.environ["GITHUB_OUTPUT"],"a") as fp: print("blank="+blob,file=fp)
PY
