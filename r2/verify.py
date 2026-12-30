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
require(c == "8320269555bbf94a1caaf55127beec103d5f3d70", "C")
base = "azazel-edge-core-0.2.4-x86_64"
issuer = "azazel-edge-release"
key = bytes.fromhex("dd62728793f94ea8edb18c125891b59b86781cd2cb62a504dd861066a81edb46")
trust = IssuerTrust(config="configured", anchor=IssuerAnchor(issuer, key))


def authenticate(slot):
    raw = (slot / (base + ".manifest.json")).read_bytes()
    sig = (slot / (base + ".manifest.json.sig")).read_bytes()
    require(sha(raw) == "047007b78501ae59001e9a0224228aa1d4cf4b882898a6f78f0c20f3e922cf8d", "manifest")
    require(sha(sig) == Path("/driver/edge-signature.sha256").read_text("ascii").strip(), "signature")
    target = manifest_signature_target(raw)
    require(sha(target) == "c0c6da85f779b5064df46426f722c3dd5ca43aa542646bc22089752d3528fb02", "target")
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
guard = Path("packaging/review/os-guard/guard_watch.py")
guard_bytes = (extracted.root / "source" / guard).read_bytes()
require(guard_bytes == (Path("/src") / guard).read_bytes(), "guard mismatch")
require(sha(artifact.read_bytes()) != "8b99ec12627579764e8e380a923599177587d94139ab78e4dcbf9c9dd8039b0b", "old C prime bundle")
intake = "source/src/azazel_nexus/edge_intake.py"
require(b'("flow_id", "technique_ids")' in (extracted.root / intake).read_bytes(), "intake without flow_id")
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
    "guard_sha256": sha(guard_bytes), "report": report, "recheck": rechecked, "edge_issuer": issuer,
    "build": {k: os.environ[k] for k in ("C", "EDGE", "DEBIAN", "RUST", "GITHUB_SHA", "GITHUB_RUN_ID")}
}, sort_keys=True) + "\n")
statement = (
    "purpose: azazel-nexus-release-bundle/v1\n"
    "product: azazel-nexus\nversion: 0.10.0a1\ntag: v0.10.0-alpha.1\n"
    f"commit: {c}\nartifact: {artifact.name}\nsha256: {sha(artifact.read_bytes())}\n"
)
(out / "release-statement.txt").write_bytes(statement.encode("ascii"))
