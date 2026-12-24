#!/bin/bash
set -euo pipefail
umask 077
[[ $RUNNER_ENVIRONMENT == github-hosted ]]
mkdir replica-test
cd replica-test
mkdir -p sample/pending-1
python3 -IB - <<'PY'
from pathlib import Path
from hashlib import sha256
import os
p=Path("sample/pending-1")
b=b"LUKS\xba\xbe\x00\x02"+os.urandom(1048576)
h=sha256(b).hexdigest()
(p/"full.luks").write_bytes(b)
(p/"unsigned.txt").write_text(f"r3-full/v1 1 zstd-3-T1 {len(b)} 256 512 {h} {h} {h}\n")
PY
pin=$(shasum -a 256 sample/pending-1/unsigned.txt | cut -d' ' -f1)
test_import(){
  python3 -IB "$SRC/replica_lab.py" "$(command -v debugfs)" "$PWD/store" "$@" 1 image
}
reject(){
  if test_import "$@" >failure 2>&1; then exit 1; fi
  [[ ! -e incoming/full.luks ]]
}
mke2fs -q -F -t ext4 -d sample store 32M
shasum -a 256 store >freeze
if python3 -IB "$SRC/replica_lab.py" "$(command -v debugfs)" "$PWD/store" "$pin" 2000000 512 2 image >failure 2>&1; then exit 1; fi
reject bad 2000000 512
reject "$pin" 2000000 1024
reject "$pin" 1000000 512
test_import "$pin" 2000000 512
if test_import "$pin" 2000000 512 >failure 2>&1; then exit 1; fi
cmp incoming/full.luks sample/pending-1/full.luks
cmp incoming/unsigned.txt sample/pending-1/unsigned.txt
shasum -a 256 -c freeze
mv incoming good
mv store first
printf x >>sample/pending-1/full.luks
mke2fs -q -F -t ext4 -d sample store 32M
reject "$pin" 2000000 512
test -f incoming/partial
echo EXT4-REPLICA-LAB-PASS

python3 -IB "$SRC/sparse_lab.py" trial
