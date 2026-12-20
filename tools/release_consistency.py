"""Offline cross-check of public alpha release evidence. No release authority."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import zlib

if __package__:
    from . import offline_bundle as bundle
else:
    import offline_bundle as bundle


VERSION = "0.10.0a1"
TAG = "v0.10.0-alpha.1"


def require(condition):
    if not condition:
        raise ValueError("inconsistent evidence")


def manifest(raw):
    cap = bundle.DEFAULT_LIMITS.max_manifest_bytes
    stream = bundle._Gunzip(raw, cap + bundle.BLOCK + (1 << 16))
    first = bundle.read_tar_header(stream, strict=True)
    require(first is not None and first.name == bundle.MANIFEST_NAME)
    require(not bundle.type_refusal(first, (b"0",)) and 0 < first.size <= cap)
    return bundle.load_manifest(stream.read_exact(first.size))


def check_document(document, commit):
    require(document["target"] == bundle.BASELINE_TARGET)
    identity = document["repository_identity"]
    require(identity.get("commit") == commit and identity.get("worktree_state") == "clean")
    require(document["slots"].get("edge-package") == "filled")
    pin = bundle._edge_package_module().GATEWAY_PINS["x86_64"]
    reviewed = bundle.reviewed_edge_digest(target=document["target"], gateway=True)
    require(reviewed is not None and reviewed[1] == pin.artifact_name)
    require(pin.artifact_name == "azazel-edge-core-0.2.4-x86_64.tar.gz")
    members = {item["path"]: item for item in document["artifacts"]
               if item["kind"] == "edge-package"}
    artifact = "edge/" + pin.artifact_name
    metadata = "edge/" + pin.manifest_name
    require(set(members) == {artifact, metadata, metadata + ".sig"})
    require(members[artifact]["sha256"] == reviewed[0])
    require(members[metadata + ".sig"]["size"] == 64)
    wheels = []
    for entry in document["artifacts"]:
        if entry["kind"] == "wheel":
            name, _, version = entry["requirement"].partition("==")
            name = bundle.canonical_name(name)
            if name in bundle.OWN_DISTRIBUTIONS:
                wheels.append((name, version))
    require(sorted(wheels) == sorted((name, VERSION) for name in bundle.OWN_DISTRIBUTIONS))


def check_statement(data, name, digest, commit):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", name))
    expected = (
        "purpose: azazel-nexus-release-bundle/v1\n"
        "product: azazel-nexus\n"
        f"version: {VERSION}\ntag: {TAG}\ncommit: {commit}\n"
        f"artifact: {name}\nsha256: {digest}\n"
    )
    require(data == expected.encode("ascii"))


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode))
    return info


def fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def check(args):
    commit = args.candidate
    require(re.fullmatch("[0-9a-f]{40}", commit) and commit != "0" * 40)
    for revision in (args.installed, args.soak, args.tag_target):
        require(revision == commit)
    statement = regular(args.statement)
    require(0 < statement.st_size <= 1024)
    with args.statement.open("rb") as source:
        data = source.read(1025)
    before = fingerprint(regular(args.bundle))
    with args.bundle.open("rb") as raw:
        require(fingerprint(os.fstat(raw.fileno())) == before)
        digest = hashlib.sha256()
        for block in iter(lambda: raw.read(1 << 20), b""):
            digest.update(block)
        check_statement(data, args.bundle.name, digest.hexdigest(), commit)
        raw.seek(0)
        check_document(manifest(raw), commit)
        require(fingerprint(os.fstat(raw.fileno())) == before)
    require(fingerprint(regular(args.bundle)) == before)
    require(fingerprint(regular(args.statement)) == fingerprint(statement))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "installed", "soak", "tag-target"):
        parser.add_argument("--" + name, required=True)
    for name in ("bundle", "statement"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        check(args)
    except (ValueError, OSError, EOFError, OverflowError, RecursionError,
            KeyError, TypeError, bundle.BundleRefused, zlib.error):
        print("BLOCK: inconsistent or unreadable release evidence", file=sys.stderr)
        return 2
    print("CONSISTENT ONLY: signature, payload, runtime and gates require separate verification")
    return 0


if __name__ == "__main__":
    sys.exit(main())
