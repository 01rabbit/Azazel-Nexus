"""Verify the separately nominated software delivery for the CF-20 gateway."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zlib

try:
    from tools import build_offline_bundle as builder, offline_bundle as bundle
except ImportError:  # direct invocation
    import build_offline_bundle as builder
    import offline_bundle as bundle

sys.path.insert(0, str(bundle.REVIEWED_ROOT / "src"))

from azazel_nexus import edge_package as edge
from azazel_nexus.edge_issuer import IssuerAnchor, IssuerRefused, IssuerTrust, load_issuer_trust

SCHEMA = "azazel-nexus/cf20-forward-delivery/v1"
ROLES = {"nexus", "edge_notices", "debian", "debian_receipt"}
SLOTS = {"edge-package": "filled", "deb": "empty", "knowledge": "empty", "model": "empty"}
DEBIAN_PROFILES = {
    "debian-uefi-amd64": ("pilot-prereqs-uefi-amd64-v2.tar",
                          "575aa6b7014ff0daae2f8b926c2614b29d86a85c09c0bb94efe1c836e48ce7aa"),
    "debian-wifi-amd64": ("gateway-prereqs-debian13-amd64-wifi.tar",
                         "750609bea877031f05edc7f91bdff6200f5c95bccd248ce26188ad14dcf6b65b"),
}
# Reviewed #83 companion inputs. This does not nominate either topology or
# approve the Edge build. Substitution requires new evidence and review.
DEBIAN_RECEIPTS = {
    "debian-uefi-amd64": ("df50393ae26cdf9b2a0709017c738ced2382a4673bd701944e98b8f6d146f6b5", 248),
    "debian-wifi-amd64": ("2f305e8a8dbe4678b891c40c43c652a4fe3199acb5e9452ea4e365429d4cb43b", 257),
}
# TODO(edge-0.2.1): replace both placeholders with the Azazel-Edge main commit
# that merged #633 and the SHA-256 of its x86_64 release wrapper
# (azazel-edge-core-0.2.1-x86_64.release.tar.gz) before this is merged.
EDGE_WRAPPERS = {
    "0000000000000000000000000000000000000000": "0000000000000000000000000000000000000000000000000000000000000000",
}
# The owner approved this key for the selected CF-20 candidate. Keep the
# configured administrator anchor, revocations and floor as the authority.
CF20_EDGE_ISSUER = IssuerAnchor(
    "azazel-edge-release",
    bytes.fromhex("dd62728793f94ea8edb18c125891b59b86781cd2cb62a504dd861066a81edb46"),
)
MAX_COMPANION = 16 << 20
HEX = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")


def require(condition, reason):
    if not condition:
        raise bundle.BundleRefused(reason)


def json_object(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON key in CF-20 delivery evidence")
        return result

    value = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(value, dict), "expected a CF-20 JSON object")
    return value


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def nomination(raw, trusted_digest):
    require(matches(HEX, trusted_digest) and sha(raw) == trusted_digest,
            "delivery nomination differs from the owner's trusted digest")
    spec = json_object(raw)
    require(spec.keys() == {"schema", "target", "nexus_revision", "edge_revision", "debian_profile",
                            "nexus_wheels", "files"}
            and spec["schema"] == SCHEMA and spec["target"] == bundle.BASELINE_TARGET
            and matches(REVISION, spec["nexus_revision"]) and matches(REVISION, spec["edge_revision"])
            and isinstance(spec["debian_profile"], str) and spec["debian_profile"] in DEBIAN_PROFILES,
            "invalid CF-20 amd64 delivery nomination")
    wheels = spec["nexus_wheels"]
    require(isinstance(wheels, dict) and set(wheels) == set(bundle.OWN_DISTRIBUTIONS)
            and all(matches(HEX, value) for value in wheels.values()),
            "both exact locally built Nexus wheel pins are required")
    files = spec["files"]
    require(isinstance(files, dict) and files.keys() == ROLES, "unexpected or missing CF-20 delivery role")
    for entry in files.values():
        require(isinstance(entry, dict) and entry.keys() == {"name", "sha256"}
                and matches(NAME, entry["name"]) and matches(HEX, entry["sha256"]),
                "invalid CF-20 delivery file pin")
    require(len({entry["name"] for entry in files.values()}) == len(files), "duplicate CF-20 delivery filename")
    name, digest = DEBIAN_PROFILES[spec["debian_profile"]]
    require(files["debian"] == {"name": name, "sha256": digest}, "unapproved Debian prerequisite volume")
    require(files["debian_receipt"]["sha256"] == DEBIAN_RECEIPTS[spec["debian_profile"]][0],
            "unreviewed Debian recipient source and notice receipt")
    require(files["edge_notices"]["sha256"] == EDGE_WRAPPERS.get(spec["edge_revision"]),
            "unreviewed Edge notice wrapper for the nominated producer")
    return spec


def regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise bundle.BundleRefused(f"expected regular CF-20 artifact: {path.name}")
    return stream


def pinned_bytes(path, expected):
    with regular(path) as stream:
        raw = stream.read(MAX_COMPANION + 1)
    require(len(raw) <= MAX_COMPANION and sha(raw) == expected, f"companion digest or size refused: {path.name}")
    return raw


def snapshot_bundle(path, destination, expected):
    digest = hashlib.sha256()
    with regular(path) as source, destination.open("xb") as sink:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
            sink.write(chunk)
            require(sink.tell() <= bundle.DEFAULT_LIMITS.max_total_bytes,
                    "CF-20 bundle exceeds candidate read cap")
    require(digest.hexdigest() == expected, "Nexus archive digest differs from its nomination")


def check_slots(document, spec):
    require(document["target"] == bundle.BASELINE_TARGET, "CF-20 requires the Nexus amd64 deployment target")
    require(document["slots"] == SLOTS, "CF-20 requires signed Gateway Edge only in the Nexus bundle slots")
    identity = document["repository_identity"]
    require(identity.get("commit") == spec["nexus_revision"] and identity.get("worktree_state") == "clean",
            "Nexus source identity differs from the nomination")

def check_source(document, root=bundle.REVIEWED_ROOT):
    identity = builder.repository_identity(root)
    require(identity["worktree_state"] == "clean" and document["repository_identity"] == identity,
            "Nexus archive does not identify this clean reviewed checkout")
    origin = f"git:{identity['commit']} worktree:clean"
    expected = []
    for source, name in builder._inputs(root):
        mode = "0755" if source.stat().st_mode & 0o111 else "0644"
        entry, _ = builder._entry(source, "source/" + name, "source", origin, mode=mode)
        expected.append(entry)
    actual = [entry for entry in document["artifacts"] if entry["kind"] == "source"]
    require(actual == expected, "unexpected, missing or changed Nexus source member")


def check_nexus_wheels(document, spec):
    own = spec["nexus_wheels"]
    actual = {}
    for entry in document["artifacts"]:
        if entry["kind"] == "wheel":
            name = bundle.canonical_name(entry["requirement"].partition("==")[0])
            if name in own:
                require(name not in actual, "duplicate locally built Nexus wheel")
                actual[name] = entry["sha256"]
    require(actual == own, "locally built Nexus wheel digests differ from the nomination")


def check_debian(path, raw_receipt, spec):
    expected = spec["files"]["debian"]
    with regular(path) as source:
        size = os.fstat(source.fileno()).st_size
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    require(digest == expected["sha256"], "Debian prerequisite bytes differ from the approved volume")
    receipt_digest, count = DEBIAN_RECEIPTS[spec["debian_profile"]]
    require(sha(raw_receipt) == receipt_digest, "unreviewed Debian recipient source and notice receipt")
    receipt = json_object(raw_receipt)
    volume = receipt.get("binaryVolume")
    require(receipt.get("scope") == "internal-recipient-byte-and-notice-verification"
            and receipt.get("profile") == spec["debian_profile"] and receipt.get("architecture") == "amd64"
            and isinstance(volume, dict) and volume.get("reviewedName") == expected["name"]
            and volume.get("expectedSha256") == digest
            and volume.get("observed") == {"size": size, "sha256": digest}
            and isinstance(receipt.get("requiredSourceFiles"), list) and bool(receipt["requiredSourceFiles"]),
            "Debian recipient source receipt differs from the exact prerequisite volume")
    notices = receipt.get("noticeSummary")
    require(isinstance(notices, dict) and notices.get("binaryPackages") == count
            and notices.get("copyrightsResolved") == count
            and notices.get("unresolvedCopyrights") == []
            and notices.get("missingBuildSourceVersions") == []
            and notices.get("unresolvedCommonLicenseReferences") == [],
            "Debian receipt has unresolved source or notice evidence")


def archive_members(raw, *, count):
    bodies = {}
    stream = bundle._Gunzip(io.BytesIO(raw), MAX_COMPANION)
    while (header := bundle.read_tar_header(stream, strict=True)) is not None:
        name = bundle.safe_member_path(header.name)
        require(not bundle.type_refusal(header, (b"0",)) and name not in bodies
                and len(bodies) < count and 0 < header.size <= MAX_COMPANION,
                "refused Edge wrapper or notice archive member")
        bodies[name] = bundle._Body(stream, header.size).read()
    bundle.read_end_of_archive(stream)
    return bodies


def check_edge(slot, wrapper, revision, trust: IssuerTrust | None):
    pin = edge.GATEWAY_PINS["x86_64"]
    selected = bundle.reviewed_edge_digest(gateway=True)
    require(selected is not None and selected[1] == pin.artifact_name, "no reviewed Gateway Edge package pin")
    trust = load_issuer_trust() if trust is None else trust
    require(trust.config == "configured" and trust.anchor == CF20_EDGE_ISSUER,
            "configured Edge issuer does not match the CF-20 candidate approval")
    inspection = edge.inspect(slot, pin=pin, cpu="x86_64", trust=trust)
    held = {row.check for row in inspection.findings if row.held}
    require(inspection.issuer.issuer_authenticated and inspection.issuer.package_digest == "sha256:" + selected[0]
            and {"package_present", "version_matches", "digest_matches"} <= held,
            "Gateway Edge requires an authorized detached signature and an approved package digest")
    require(sha(wrapper) == EDGE_WRAPPERS.get(revision),
            "unreviewed Edge notice wrapper for the nominated producer")
    stem = pin.artifact_name.removesuffix(".tar.gz")
    licenses = stem + ".licenses.tar.gz"
    checksums = stem + ".SHA256SUMS"
    members = archive_members(wrapper, count=4)
    names = (pin.artifact_name, pin.manifest_name, licenses)
    require(members.keys() == {*names, checksums}
            and members[checksums] == "".join(f"{sha(members[name])}  {name}\n" for name in names).encode()
            and sha(members[pin.artifact_name]) == selected[0]
            and members[pin.manifest_name] == (slot / pin.manifest_name).read_bytes(),
            "Edge notice wrapper differs from the exact signed package")
    notices = archive_members(members[licenses], count=512)
    record = json_object(notices.pop("NOTICE.json", b""))
    require(bool(notices) and record.get("schema") == "azazel-edge-core/release-notices/v1"
            and record.get("architecture") == "x86_64" and record.get("source_commit") == revision
            and record.get("artifact") == pin.artifact_name and record.get("artifact_sha256") == selected[0]
            and record.get("files") == {name: sha(data) for name, data in notices.items()},
            "Edge notice record does not cover this payload and original notice set")


def verify(delivery, spec, *, trust=None):
    require(delivery.is_dir() and not delivery.is_symlink(), "expected a separate CF-20 delivery directory")
    files = spec["files"]
    require({path.name for path in delivery.iterdir()} == {entry["name"] for entry in files.values()},
            "CF-20 delivery contains an unapproved or missing file")

    def path(role):
        return delivery / files[role]["name"]

    with tempfile.TemporaryDirectory(prefix="cf20-delivery-") as scratch:
        snapshot = Path(scratch) / "bundle.tar.gz"
        snapshot_bundle(path("nexus"), snapshot, files["nexus"]["sha256"])
        extracted = bundle.extract_bundle(snapshot, Path(scratch) / "extracted")
        check_slots(extracted.manifest, spec)
        check_source(extracted.manifest)
        check_nexus_wheels(extracted.manifest, spec)
        bundle.verify_extracted(extracted)
        check_edge(extracted.root / "edge", pinned_bytes(path("edge_notices"), files["edge_notices"]["sha256"]),
                   spec["edge_revision"], trust)
        check_debian(path("debian"), pinned_bytes(path("debian_receipt"), files["debian_receipt"]["sha256"]), spec)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("delivery", type=Path)
    parser.add_argument("nomination", type=Path)
    parser.add_argument("trusted_sha256", help="nomination hash obtained independently from the owner")
    args = parser.parse_args(argv)
    try:
        with regular(args.nomination) as source:
            raw = source.read(65537)
        require(len(raw) <= 65536, "CF-20 nomination exceeds its byte cap")
        verify(args.delivery, nomination(raw, args.trusted_sha256))
    except (OSError, ValueError, RecursionError, zlib.error, bundle.BundleRefused,
            edge.EdgePackageRefused, IssuerRefused, subprocess.CalledProcessError) as error:
        parser.exit(2, f"CF-20 delivery refused: {error}\n")
    print("CF-20 scope and companion checks passed against the supplied trusted nomination digest.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
