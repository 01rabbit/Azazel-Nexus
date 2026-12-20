set -euo pipefail
umask 022
test "$(id -u)" != 0
test "$(git rev-parse HEAD)" = "$C"
test -z "$(git status --porcelain)"
base=azazel-edge-core-0.2.3-x86_64
release="/release/$base.release.tar.gz"
slot=/work/incoming/edge-slot
digest=d24efe2612230f75af8c745cd7fc75cd88dd160be86905aae3b5ab9dab83ed3c
sig=d16489ab947b6f43003b84ff3aa933750d32580e675a0c60d672fcf8cfe72740
python3 -B /edge/packaging/nexus-core/nexus_core_acquire.py "$release" "$digest" /work/incoming
base64 -d /driver/edge-signature.b64 > "$slot/$base.manifest.json.sig"
echo "$sig  $slot/$base.manifest.json.sig" | sha256sum -c -
python3 -B -m tools.check_gateway_handoff "$release" "$slot"
export PYTHONPATH=/src/src:/src
python3 -B /driver/verify.py "$slot"
openssl pkeyutl -verify -pubin -keyform DER -inkey /work/issuer.der -rawin -in /work/target.bin -sigfile "$slot/$base.manifest.json.sig"
bundle=azazel-nexus-0.10.0a1-debian13-x86_64.tar.gz
python3 -B tools/build_offline_bundle.py --output "/out/$bundle" --wheelhouse /work/wheels \
  --edge-package "$slot" --edge-source "Azazel-Edge $EDGE release $digest signature $sig GitHub Actions x86_64 Debian 13" >/work/build-manifest.json
python3 -B /driver/verify.py "$slot" "/out/$bundle"
cp /work/wheels/wheelhouse.json /out/
cp /work/incoming/"$base.licenses.tar.gz" /out/
cp /work/incoming/"$base.SHA256SUMS" /out/
cp "$slot/$base.manifest.json.sig" /out/
cp "$release" /out/
dpkg-query -W >/out/debian-packages.txt
test -z "$(git status --porcelain)"
cd /out
sha256sum * > /work/SHA256SUMS
mv /work/SHA256SUMS .
sha256sum -c SHA256SUMS
