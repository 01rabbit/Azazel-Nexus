"""Verify unsigned review build against fixed hashes, then use a transient lab trust root."""
import hashlib
from pathlib import Path
import sys
import tarfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from azazel_nexus.edge_issuer import EdgeFloor, IssuerAnchor, IssuerTrust, manifest_signature_target
from azazel_nexus.edge_package import GATEWAY_PINS, inspect
from tools.check_gateway_handoff import check, MANIFEST, PAYLOAD, STEM, WRAPPER
from tools import offline_bundle

root = Path("/tmp/slot")
root.mkdir()
wrapper = Path(sys.argv[1])
assert hashlib.sha256(wrapper.read_bytes()).hexdigest() == WRAPPER
assert offline_bundle.reviewed_edge_digest(gateway=True) == (PAYLOAD, STEM + ".tar.gz")
with tarfile.open(wrapper) as archive:
    for suffix, digest in [(".tar.gz", PAYLOAD), (".manifest.json", MANIFEST)]:
        member = archive.getmember(STEM + suffix)
        assert member.isreg()
        content = archive.extractfile(member).read()
        assert hashlib.sha256(content).hexdigest() == digest
        (root / member.name).write_bytes(content)
key = Ed25519PrivateKey.generate()
pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
manifest = (root / (STEM + ".manifest.json")).read_bytes()
sig = root / (STEM + ".manifest.json.sig")
sig.write_bytes(key.sign(manifest_signature_target(manifest)))
check(wrapper, root)
with tarfile.open(root / (STEM + ".tar.gz")) as archive:
    assert sorted(archive.getnames()) == ["bin/azazel-edge-core", "config/redirect_policy.yaml"]
    for member in archive:
        assert member.isreg()
        archive.extract(member, root, filter="data")
assert (root / "config/redirect_policy.yaml").read_bytes() == Path("packaging/decoy/edge-redirect-policy.yaml").read_bytes()
old = "sha256:adef78e14f6dd431ba87846a63ec5cdc58b05a9059547491c67e3a0b47381b5b"
for v, digest, expected in [
        ("0.2.3", old, "held"), ("0.2.4", "sha256:" + PAYLOAD, "held"),
        ("0.2.4", old, "replayed"), ("0.2.5", old, "below_floor")]:
    trust = IssuerTrust(config="configured", anchor=IssuerAnchor("review-only", pub),
                        floor=EdgeFloor(v, digest), floor_status="present", revocation_status="none")
    result = inspect(root, cpu="x86_64", pin=GATEWAY_PINS["x86_64"], trust=trust)
    print(v, result.issuer.issuer_status, result.issuer.floor_status)
    assert result.issuer.digest_verified and result.issuer.issuer_authenticated
    assert result.issuer.floor_status == expected
sig.write_bytes(b"x" * 64)
assert not inspect(root, cpu="x86_64", pin=GATEWAY_PINS["x86_64"], trust=trust).issuer.issuer_authenticated
print("C prime ephemeral issuer and floor matrix PASS")
