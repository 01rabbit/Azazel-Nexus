"""Review only. Fixed container paths, no deployment entry point."""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from azazel_nexus.edge_issuer import EdgeFloor, IssuerAnchor, IssuerTrust
from azazel_nexus.edge_package import inspect, GATEWAY_PINS
from tools.offline_bundle import extract_and_verify, recheck_tree

OLD = "adef78e14f6dd431ba87846a63ec5cdc58b05a9059547491c67e3a0b47381b5b"
NEW = "79a1c7b4bc1cc6c786faead09c5126ca265c5093d61561ef2116b05f649e90c8"
BASE = "azazel-edge-core-0.2.3-x86_64"
TAR = BASE + ".tar.gz"
SIG = BASE + ".manifest.json.sig"
FILES = {
    TAR: NEW,
    SIG: "d16489ab947b6f43003b84ff3aa933750d32580e675a0c60d672fcf8cfe72740",
    BASE + ".manifest.json": "16a4484325260dc22da88645f37b30301bcc62d9e9aa94c6c6ce3b77b661581a",
    "bin/azazel-edge-core": "105e3b1f5f2bea980d26714607555c4ef4e0c9de9aff020c9722a794494ebdb8",
    "config/redirect_policy.yaml": "9f3673034ceeedba54bac666cf4cc99cf747eca3de7e6a7814ed4b7915d83c56",
}
WEB = Path("/c/packaging/decoy/edge-redirect-policy.yaml").read_bytes()


def exact(root):
    for name, digest in FILES.items():
        p = root / name
        if p.is_symlink() or not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            return False
    return True


def inspect_slot(root, floor):
    trust = IssuerTrust(
        config="configured",
        anchor=IssuerAnchor("azazel-edge-release", bytes.fromhex(
            "dd62728793f94ea8edb18c125891b59b86781cd2cb62a504dd861066a81edb46")),
        floor=EdgeFloor("0.2.3", "sha256:" + floor) if floor else None,
        floor_status="present" if floor else "absent",
        revocation_status="none",
    )
    return inspect(root, pin=GATEWAY_PINS["x86_64"], trust=trust).issuer


def recovery(before, current, continuity):
    # Synthetic checkpoints. Unknown is never evidence of absence.
    if not continuity or before != "absent" or current != "absent":
        return "hold"
    return "offline-R-only"


class Migration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tarfile
        base = Path(tempfile.mkdtemp())
        verified, report = extract_and_verify(Path("/bundle.tgz"), base / "verified")
        recheck_tree(verified.root, expected_manifest_sha256=report["manifest_sha256"])
        cls.source = base / "slot"
        shutil.copytree(verified.root / "edge", cls.source)
        with tarfile.open(cls.source / TAR) as archive:
            for name in ("bin/azazel-edge-core", "config/redirect_policy.yaml"):
                member = archive.getmember(name)
                if not member.isreg():
                    raise ValueError(name)
                archive.extract(member, cls.source, filter="data")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.slot = shutil.copytree(self.source, self.work / "stage")

    def test_pins(self):
        self.assertEqual(Path("/c/packaging/offline/edge-artifact-gateway.sha256")
                         .read_text().split()[0], NEW)
        self.assertTrue(exact(self.slot))

    def test_floor(self):
        for digest, expected in [(None, "absent"), (OLD, "replayed"), (NEW, "held")]:
            with self.subTest(expected=expected):
                issuer = inspect_slot(self.slot, digest)
                self.assertTrue(issuer.digest_verified)
                self.assertTrue(issuer.issuer_authenticated)
                self.assertEqual(issuer.floor_status, expected)

    def test_bad_members(self):
        for name in FILES:
            with self.subTest(name=name):
                p = self.slot / name
                p.unlink()
                self.assertFalse(exact(self.slot))
                p.write_bytes(b"changed")
                self.assertFalse(exact(self.slot))
                p.unlink()
                p.symlink_to(self.source / name)
                self.assertFalse(exact(self.slot))
                p.unlink()
                shutil.copy2(self.source / name, p)

    def test_old_signature(self):
        shutil.copyfile("/c/packaging/offline/edge-gateway-cf20.manifest.json.sig", self.slot / SIG)
        self.assertFalse(exact(self.slot))
        self.assertFalse(inspect_slot(self.slot, None).issuer_authenticated)

    def test_installer_gate(self):
        import subprocess
        policy = self.work / "etc/azazel/decoy/edge-redirect-policy.yaml"
        policy.parent.mkdir(parents=True)
        def check():
            return subprocess.run(
                ["sh", "/c/packaging/install.sh", "--check-redirect-policy-only"],
                env={"PATH": "/usr/bin:/bin", "DESTDIR": str(self.work)},
                capture_output=True, text=True, timeout=10)
        self.assertNotEqual(check().returncode, 0)
        legacy = (self.slot / "config/redirect_policy.yaml").read_bytes()
        policy.write_bytes(legacy)
        self.assertNotEqual(check().returncode, 0)
        self.assertEqual(policy.read_bytes(), legacy)
        policy.unlink()
        policy.symlink_to("/c/packaging/decoy/edge-redirect-policy.yaml")
        self.assertNotEqual(check().returncode, 0)
        policy.unlink()
        policy.write_bytes(WEB)
        result = check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("redirect policy bytes match", result.stdout)
        policy.write_bytes(WEB + b" ")
        self.assertNotEqual(check().returncode, 0)

    def test_policy_stop(self):
        embedded = (self.slot / "config/redirect_policy.yaml").read_bytes()
        self.assertIn(b"22: 12222", embedded)
        self.assertNotIn(b"22: 12222", WEB)
        self.assertIn(b"80: 18080", WEB)
        self.assertIn(b"8080: 18080", WEB)
        for unit in ("azazel-edge-core", "azazel-edge-gateway"):
            data = Path("/c/packaging/systemd", unit + ".service").read_text()
            self.assertIn("AZAZEL_REDIRECT_POLICY_PATH=/opt/azazel/edge-core/config/redirect_policy.yaml", data)

    def test_interrupted_offline_recovery(self):
        for phase in range(4):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                live, saved, policy = root / "live", root / "saved", root / "policy"
                live.mkdir()
                (live / "marker").write_bytes(b"old")
                state = root / "S"
                state.write_bytes(b"head1")
                policy.write_bytes(b"legacy")
                staged = shutil.copytree(self.slot, root / "new")
                self.assertTrue(exact(staged))
                if phase >= 1:
                    live.rename(saved)
                if phase >= 2:
                    staged.rename(live)
                if phase >= 3:
                    temp = root / "web"
                    temp.write_bytes(WEB)
                    os.replace(temp, policy)
                state.write_bytes(b"head1+head2")
                self.assertEqual(recovery("absent", "absent", True), "offline-R-only")
                if saved.exists():
                    if live.exists():
                        live.rename(root / "quarantine")
                    saved.rename(live)
                policy.rename(root / "disabled")
                self.assertFalse(policy.exists())
                self.assertEqual((live / "marker").read_bytes(), b"old")
                self.assertEqual(state.read_bytes(), b"head1+head2")

    def test_no_downgrade(self):
        for floor in (NEW, OLD, "unknown", "unreadable"):
            self.assertEqual(recovery("absent", floor, True), "hold")
            self.assertEqual(recovery(floor, "absent", True), "hold")
        self.assertEqual(recovery("absent", "absent", False), "hold")


if __name__ == "__main__":
    unittest.main()
