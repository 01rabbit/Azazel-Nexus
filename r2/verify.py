"""Validate the slot and, again after extraction, the bytes to be signed."""
import hashlib
import json
import os
from pathlib import Path
import sys
from azazel_nexus.edge_issuer import IssuerAnchor, IssuerTrust, manifest_signature_target, verify_issuer
from tools import offline_bundle as bundle


def require(condition, label):
    if not condition:
        raise SystemExit("R2 refused: " + label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


c = os.environ["C"]
require(c == "99b6e81cebf7b3898cc3aef6d95cf9817de42bee", "C")
base = "azazel-edge-core-0.2.3-x86_64"
issuer = "azazel-edge-release"
key = bytes.fromhex("dd62728793f94ea8edb18c125891b59b86781cd2cb62a504dd861066a81edb46")
trust = IssuerTrust(config="configured", anchor=IssuerAnchor(issuer, key))


def authenticate(slot):
    raw = (slot / (base + ".manifest.json")).read_bytes()
    sig = (slot / (base + ".manifest.json.sig")).read_bytes()
    require(sha(raw) == "16a4484325260dc22da88645f37b30301bcc62d9e9aa94c6c6ce3b77b661581a", "manifest")
    require(sha(sig) == "d16489ab947b6f43003b84ff3aa933750d32580e675a0c60d672fcf8cfe72740", "signature")
    target = manifest_signature_target(raw)
    require(sha(target) == "4cc928e54041d2704414b4c7e4172b0b994f05ccd268da3a8ccccb2a414eaf44", "target")
    require(verify_issuer(raw, sig, trust) == ("authenticated", issuer), "Edge issuer")
    print("Edge authenticated:", issuer)
    return target


slot = Path(sys.argv[1])
target = authenticate(slot)
if len(sys.argv) == 2:
    Path("/work/target.bin").write_bytes(target)
    Path("/work/issuer.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + key)
    sys.exit(0)

artifact = Path(sys.argv[2])
out = artifact.parent
extracted, report = bundle.extract_and_verify(artifact, Path("/work/verified"))
doc = extracted.manifest
wheels = json.loads(Path("/work/wheels/wheelhouse.json").read_bytes())
for record in (doc, wheels):
    identity = record["repository_identity"]
    require(identity["commit"] == c and identity["worktree_state"] == "clean", "source identity")
require(doc["target"] == "debian-13-x86_64-cp313", "target")
require(doc["slots"]["edge-package"] == "filled", "Edge slot")
for package in ("azazel_nexus", "azazel_nexus_runtime"):
    require(sum(w["file"].startswith(package + "-0.10.0a1-") for w in wheels["wheels"]) == 1, package)
authenticate(extracted.root / "edge")
rechecked = bundle.recheck_tree(extracted.root, expected_manifest_sha256=report["manifest_sha256"])
(out / "MANIFEST.json").write_bytes(extracted.manifest_bytes)
(out / "verification.json").write_text(json.dumps({
    "report": report, "recheck": rechecked, "edge_issuer": issuer,
    "build": {k: os.environ[k] for k in ("C", "EDGE", "DEBIAN", "RUST", "GITHUB_SHA", "GITHUB_RUN_ID")}
}, sort_keys=True) + "\n")
statement = (
    "purpose: azazel-nexus-release-bundle/v1\n"
    "product: azazel-nexus\nversion: 0.10.0a1\ntag: v0.10.0-alpha.1\n"
    f"commit: {c}\nartifact: {artifact.name}\nsha256: {sha(artifact.read_bytes())}\n"
)
(out / "release-statement.txt").write_bytes(statement.encode("ascii"))
