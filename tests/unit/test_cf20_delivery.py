"""Exercise CF-20 scope refusals independently of the hardware evidence gate."""
import json
import shutil

import pytest

from azazel_nexus import edge_package as edge
from azazel_nexus.edge_issuer import IssuerAnchor, IssuerTrust, manifest_signature_target
from tools import offline_bundle as bundle
from tools import verify_cf20_delivery as forward
from signing_oracle import public_key_for, sign_detached

from _edge_package_fixture import archive, elf_stub, write_package
from test_offline_bundle import _repo
from test_offline_install_bundle import _wheelhouse

REVISION = "1" * 40
EDGE_REVISION = next(iter(forward.EDGE_WRAPPERS))


def selection():
    files = {role: {"name": f"{role}.tar.gz", "sha256": "2" * 64} for role in forward.ROLES}
    profile = "debian-wifi-amd64"
    name, digest = forward.DEBIAN_PROFILES[profile]
    files["debian"] = {"name": name, "sha256": digest}
    files["debian_receipt"]["sha256"] = forward.DEBIAN_RECEIPTS[profile][0]
    files["edge_notices"]["sha256"] = forward.EDGE_WRAPPERS[EDGE_REVISION]
    return {"schema": forward.SCHEMA, "target": bundle.BASELINE_TARGET, "nexus_revision": REVISION,
            "edge_revision": EDGE_REVISION, "debian_profile": profile,
            "nexus_wheels": {name: "5" * 64 for name in bundle.OWN_DISTRIBUTIONS}, "files": files}


def reviewed(spec):
    raw = json.dumps(spec).encode()
    return forward.nomination(raw, forward.sha(raw))


@pytest.mark.parametrize("role", ["knowledge", "model", "gadget", "pi", "zero", "iso"])
def test_nomination_refuses_extra_roles_even_when_hash_matches(role):
    spec = selection()
    spec["files"][role] = {"name": f"{role}.zip", "sha256": "3" * 64}
    with pytest.raises(bundle.BundleRefused, match="delivery role"):
        reviewed(spec)


def test_independent_nomination_digest_and_debian_selection_are_required():
    spec = selection()
    assert reviewed(spec) == spec
    with pytest.raises(bundle.BundleRefused, match="trusted digest"):
        forward.nomination(json.dumps(spec).encode(), "0" * 64)
    spec["files"]["debian"]["sha256"] = "3" * 64
    with pytest.raises(bundle.BundleRefused, match="unapproved Debian"):
        reviewed(spec)


@pytest.mark.parametrize("role,state", [("edge-package", "empty"), ("knowledge", "filled"),
                                         ("model", "filled"), ("deb", "filled")])
def test_bundle_refuses_preview_or_unexpected_slots(role, state):
    manifest = {"target": bundle.BASELINE_TARGET, "slots": {**forward.SLOTS, role: state},
                "repository_identity": {"commit": REVISION, "worktree_state": "clean"}}
    with pytest.raises(bundle.BundleRefused, match="bundle slots"):
        forward.check_slots(manifest, selection())


@pytest.mark.parametrize("target,revision", [("debian-13-aarch64-cp313", REVISION),
                                               (bundle.BASELINE_TARGET, "3" * 40)])
def test_wrong_architecture_or_source_refused(target, revision):
    manifest = {"target": target, "slots": forward.SLOTS,
                "repository_identity": {"commit": revision, "worktree_state": "clean"}}
    with pytest.raises(bundle.BundleRefused, match="amd64 deployment|source identity"):
        forward.check_slots(manifest, selection())


@pytest.mark.parametrize("extra", ["debian-live.iso", "Azazel-Gadget.tar.gz", "Azazel-Pi.tar.gz",
                                   "Azazel-Zero.tar.gz", "knowledge.zip", "model.gguf"])
def test_directory_rejects_unlisted_file_and_changed_bundle(tmp_path, extra):
    spec = reviewed(selection())
    for entry in spec["files"].values():
        (tmp_path / entry["name"]).write_bytes(b"artifact")
    iso = tmp_path / extra
    iso.touch()
    with pytest.raises(bundle.BundleRefused, match="unapproved or missing"):
        forward.verify(tmp_path, spec)
    iso.unlink()
    with pytest.raises(bundle.BundleRefused, match="archive digest"):
        forward.verify(tmp_path, spec)


def test_debian_evidence_must_bind_actual_volume_and_architecture(tmp_path, monkeypatch):
    spec = selection()
    path = tmp_path / spec["files"]["debian"]["name"]
    path.write_bytes(b"synthetic prerequisite volume")
    digest = forward.sha(path.read_bytes())
    spec["files"]["debian"]["sha256"] = digest
    receipt = {"scope": "internal-recipient-byte-and-notice-verification",
               "profile": spec["debian_profile"], "architecture": "amd64",
               "binaryVolume": {"reviewedName": path.name, "expectedSha256": digest,
                                "observed": {"size": path.stat().st_size, "sha256": digest}},
               "requiredSourceFiles": [{"path": "source.dsc"}],
               "noticeSummary": {"binaryPackages": 257, "copyrightsResolved": 257,
                                  "unresolvedCopyrights": [], "missingBuildSourceVersions": [],
                                 "unresolvedCommonLicenseReferences": []}}
    def check():
        raw = json.dumps(receipt).encode()
        monkeypatch.setitem(forward.DEBIAN_RECEIPTS, spec["debian_profile"], (forward.sha(raw), 257))
        forward.check_debian(path, raw, spec)
    check()
    receipt["architecture"] = "arm64"
    with pytest.raises(bundle.BundleRefused, match="recipient source receipt"):
        check()
    receipt["architecture"] = "amd64"
    receipt["noticeSummary"]["missingBuildSourceVersions"] = ["linux@unavailable"]
    with pytest.raises(bundle.BundleRefused, match="unresolved source or notice"):
        check()
    path.write_bytes(b"changed prerequisite volume")
    with pytest.raises(bundle.BundleRefused, match="bytes differ"):
        check()


def test_source_requires_exact_reviewed_checkout_and_member_set(tmp_path):
    root = _repo(tmp_path)
    identity = forward.builder.repository_identity(root)
    origin = f"git:{identity['commit']} worktree:clean"
    members = [
        forward.builder._entry(source, "source/" + name, "source", origin,
                               mode="0755" if source.stat().st_mode & 0o111 else "0644")[0]
        for source, name in forward.builder._inputs(root)
    ]
    manifest = {"repository_identity": identity, "artifacts": members}
    forward.check_source(manifest, root)
    members.append({**members[-1], "path": "source/Azazel-Pi.tar.gz"})
    with pytest.raises(bundle.BundleRefused, match="Nexus source member"):
        forward.check_source(manifest, root)


def test_own_wheel_digest_cannot_be_replaced_even_if_version_matches():
    spec = selection()
    wheels = [{"kind": "wheel", "requirement": f"{name}==1.0", "sha256": digest}
              for name, digest in spec["nexus_wheels"].items()]
    manifest = {"artifacts": wheels}
    forward.check_nexus_wheels(manifest, spec)
    wheels[0]["sha256"] = "6" * 64
    with pytest.raises(bundle.BundleRefused, match="wheel digests"):
        forward.check_nexus_wheels(manifest, spec)


def test_edge_requires_authorized_signer_reviewed_pin_and_bound_companion(tmp_path, monkeypatch):
    pin = edge.GATEWAY_PINS["x86_64"]
    digest, _ = write_package(tmp_path, pin=pin, binary=elf_stub(pin.architecture),
                              manifest_overrides={"capabilities": [edge.GATEWAY_OBSERVATION_CAPABILITY]})
    selection = (digest.removeprefix("sha256:"), pin.artifact_name)
    monkeypatch.setattr(bundle, "reviewed_edge_digest", lambda **_: selection)
    raw = (tmp_path / pin.manifest_name).read_bytes()
    signature = tmp_path / (pin.manifest_name + ".sig")
    trust = IssuerTrust("configured", IssuerAnchor("test-issuer", public_key_for(b"A" * 32)),
                        revocation_status="none")
    candidate = IssuerAnchor("approved-test-issuer", public_key_for(b"A" * 32))
    monkeypatch.setattr(forward, "CF20_EDGE_ISSUER", candidate)
    for identity, seed in ((trust.anchor.issuer, b"A" * 32), (candidate.issuer, b"B" * 32)):
        other = IssuerTrust("configured", IssuerAnchor(identity, public_key_for(seed)),
                            revocation_status="none")
        signature.write_bytes(sign_detached(seed=seed, message=manifest_signature_target(raw)))
        with pytest.raises(bundle.BundleRefused, match="does not match the CF-20 candidate"):
            forward.check_edge(tmp_path, b"", REVISION, other)
    trust = IssuerTrust("configured", candidate, revocation_status="none")
    signature.unlink()
    for untrusted in (None, b"B" * 32):
        if untrusted:
            signature.write_bytes(sign_detached(seed=untrusted, message=manifest_signature_target(raw)))
        with pytest.raises(bundle.BundleRefused, match="authorized detached signature"):
            forward.check_edge(tmp_path, b"", REVISION, trust)
    signature.write_bytes(sign_detached(seed=b"A" * 32, message=manifest_signature_target(raw)))
    wrapper = notice_wrapper(tmp_path, pin, selection[0])
    monkeypatch.setitem(forward.EDGE_WRAPPERS, REVISION, forward.sha(wrapper))
    forward.check_edge(tmp_path, wrapper, REVISION, trust)
    unreadable = IssuerTrust("configured", candidate, revocation_status="unreadable")
    with pytest.raises(bundle.BundleRefused, match="approved package digest"):
        forward.check_edge(tmp_path, wrapper, REVISION, unreadable)
    with pytest.raises(bundle.BundleRefused, match="unreviewed Edge notice wrapper"):
        forward.check_edge(tmp_path, wrapper, "4" * 40, trust)
    monkeypatch.setitem(forward.EDGE_WRAPPERS, "4" * 40, forward.sha(wrapper))
    with pytest.raises(bundle.BundleRefused, match="notice record"):
        forward.check_edge(tmp_path, wrapper, "4" * 40, trust)
    monkeypatch.setattr(bundle, "reviewed_edge_digest", lambda **_: ("4" * 64, pin.artifact_name))
    with pytest.raises(bundle.BundleRefused, match="approved package digest"):
        forward.check_edge(tmp_path, wrapper, REVISION, trust)


def notice_wrapper(path, pin, digest):
    notices = {"LICENSE": b"one original notice"}
    fields = {"schema": "azazel-edge-core/release-notices/v1", "architecture": "x86_64",
              "source_commit": REVISION, "artifact": pin.artifact_name, "artifact_sha256": digest,
              "files": {name: forward.sha(raw) for name, raw in notices.items()}}
    notices["NOTICE.json"] = json.dumps(fields).encode()
    stem = pin.artifact_name.removesuffix(".tar.gz")
    members = {pin.artifact_name: (path / pin.artifact_name).read_bytes(),
               pin.manifest_name: (path / pin.manifest_name).read_bytes(),
               stem + ".licenses.tar.gz": archive(notices)}
    members[stem + ".SHA256SUMS"] = "".join(
        f"{forward.sha(raw)}  {name}\n" for name, raw in members.items()
    ).encode()
    return archive(members)


def test_complete_synthetic_delivery_uses_all_authoritative_checks(tmp_path, monkeypatch):
    root = _repo(tmp_path / "reviewed")
    identity = forward.builder.repository_identity(root)
    wheelhouse = _wheelhouse(tmp_path / "wheels", identity["commit"])
    original_source_check = forward.check_source
    monkeypatch.setattr(forward, "check_source", lambda document: original_source_check(document, root))
    monkeypatch.setattr(bundle, "reviewed_pins", lambda **_: ({}, {
        name: "0.10.0a1" for name in bundle.OWN_DISTRIBUTIONS
    }))

    slot = tmp_path / "slot"
    pin = edge.GATEWAY_PINS["x86_64"]
    digest, _ = write_package(slot, pin=pin, binary=elf_stub(pin.architecture),
                              manifest_overrides={"capabilities": [edge.GATEWAY_OBSERVATION_CAPABILITY]})
    for directory in ("bin", "config"):
        shutil.rmtree(slot / directory)
    raw = (slot / pin.manifest_name).read_bytes()
    (slot / (pin.manifest_name + ".sig")).write_bytes(
        sign_detached(seed=b"A" * 32, message=manifest_signature_target(raw)))
    expected = digest.removeprefix("sha256:")
    monkeypatch.setattr(bundle, "reviewed_edge_digest", lambda *_, **__: (expected, pin.artifact_name))
    wrapper = notice_wrapper(slot, pin, expected)

    delivery = tmp_path / "delivery"
    delivery.mkdir()
    nexus_path = delivery / "nexus.tar.gz"
    manifest = forward.builder.build_install_bundle(root, nexus_path, wheelhouse=wheelhouse,
                                                   edge_package=slot, edge_source="test")
    receipts = manifest["artifacts"]
    spec = selection()
    spec["nexus_revision"] = identity["commit"]
    spec["edge_revision"] = REVISION
    for entry in receipts:
        if entry["kind"] == "wheel":
            spec["nexus_wheels"][entry["requirement"].partition("==")[0]] = entry["sha256"]

    volume = b"synthetic Debian delivery"
    volume_sha = forward.sha(volume)
    profile = spec["debian_profile"]
    volume_name = spec["files"]["debian"]["name"]
    monkeypatch.setitem(forward.DEBIAN_PROFILES, profile, (volume_name, volume_sha))
    receipt = json.dumps({
        "scope": "internal-recipient-byte-and-notice-verification", "profile": profile, "architecture": "amd64",
        "binaryVolume": {"reviewedName": volume_name, "expectedSha256": volume_sha,
                         "observed": {"size": len(volume), "sha256": volume_sha}},
        "requiredSourceFiles": [{"path": "example.dsc"}],
        "noticeSummary": {"binaryPackages": 1, "copyrightsResolved": 1, "unresolvedCopyrights": [],
                          "missingBuildSourceVersions": [], "unresolvedCommonLicenseReferences": []},
    }).encode()
    monkeypatch.setitem(forward.DEBIAN_RECEIPTS, profile, (forward.sha(receipt), 1))
    monkeypatch.setitem(forward.EDGE_WRAPPERS, REVISION, forward.sha(wrapper))
    for role, raw in {"nexus": nexus_path.read_bytes(), "edge_notices": wrapper,
                      "debian": volume, "debian_receipt": receipt}.items():
        entry = spec["files"][role]
        (delivery / entry["name"]).write_bytes(raw)
        entry["sha256"] = forward.sha(raw)

    trust = IssuerTrust("configured", IssuerAnchor("test-issuer", public_key_for(b"A" * 32)),
                        revocation_status="none")
    monkeypatch.setattr(forward, "CF20_EDGE_ISSUER", trust.anchor)
    monkeypatch.setattr(forward, "load_issuer_trust", lambda: trust)
    forward.verify(delivery, reviewed(spec))
