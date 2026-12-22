"""Synthetic decisions only. No device, network or deployment operations."""
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import os
import unittest

D6 = ("console", "wan_off", "cold", "rescue_verified", "boot_gap_review",
      "identity", "no_write_evidence", "read_only", "power_and_unlock",
      "independent_capacity", "replacement_boot", "d6_current")
D2 = ("distinct_physical_store", "signed_generation", "source_reread",
      "closed_ciphertext", "replica_reread", "restore_without_primary",
      "restored_digest", "offline_boot", "protected_and_data", "dual_review",
      "clone_interruption_test", "approved_diff", "fresh_state", "d2_current")
POST = ("post_checks", "management", "wan_guard", "audit_continuity",
        "old_edge", "private_map", "new_registration", "selective_capture",
        "second_copy", "isolated_r_restore")


def model(stage, proof, guard_count, floor):
    if type(proof) is not dict:
        return "HOLD"
    if floor == "advanced":
        return "FORWARD_ONLY"
    if floor != "unchanged" or type(guard_count) is not int:
        return "HOLD"
    if stage not in ("capture", "change", "interrupted", "post"):
        return "HOLD"
    if stage == "interrupted":
        return "PRESERVE_AND_REVIEW"
    if guard_count not in (0, 18) or (stage == "post" and guard_count != 18):
        return "HOLD"
    required = D6
    if stage != "capture":
        required += D2
    if stage == "post":
        required += POST
    if any(proof.get(k) is not True for k in required):
        return "HOLD"
    return "LAB_" + stage.upper() + "_EVIDENCE_ONLY"


class Review(unittest.TestCase):
    def test_fail_closed(self):
        for stage, required in (("capture", D6), ("change", D6 + D2),
                                ("post", D6 + D2 + POST)):
            proof = dict.fromkeys(required, True)
            self.assertEqual(model(stage, proof, 18, "unchanged"),
                             "LAB_" + stage.upper() + "_EVIDENCE_ONLY")
            for key in required:
                for value in (False, None, 1, "true"):
                    with self.subTest(stage=stage, key=key, value=value):
                        self.assertEqual(model(stage, {**proof, key:value}, 18, "unchanged"), "HOLD")
                missing = proof.copy()
                del missing[key]
                self.assertEqual(model(stage, missing, 18, "unchanged"), "HOLD")

    def test_transitions(self):
        for malformed in (None, [], "true"):
            self.assertEqual(model("change", malformed, 0, "unchanged"), "HOLD")
        proof = dict.fromkeys(D6 + D2 + POST, True)
        self.assertEqual(model("change", dict.fromkeys(D6, True), 0, "unchanged"), "HOLD")
        self.assertEqual(model("change", proof, 0, "unchanged"), "LAB_CHANGE_EVIDENCE_ONLY")
        for n in [*range(1, 18), 19, None, False]:
            self.assertEqual(model("change", proof, n, "unchanged"), "HOLD")
        self.assertEqual(model("post", proof, 0, "unchanged"), "HOLD")
        self.assertEqual(model("interrupted", proof, 4, "unchanged"), "PRESERVE_AND_REVIEW")
        self.assertEqual(model("post", proof, 18, "advanced"), "FORWARD_ONLY")
        self.assertEqual(model("change", proof, 18, "unknown"), "HOLD")
        self.assertEqual(model("reconnect", proof, 18, "unchanged"), "HOLD")

    def test_replica(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidSignature, InvalidTag
        sha = lambda b: hashlib.sha256(b).digest()
        signer = Ed25519PrivateKey.generate()
        public = signer.public_key()
        key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        context = b"cf20-exception-lab/v1 generation=2"
        raw = os.urandom(4 << 20)
        cipher = nonce + AESGCM(key).encrypt(nonce, raw, context)
        expected = sha(raw)
        signature = signer.sign(context + expected + sha(cipher))

        def recover(src, target, generation=context, decrypt_key=key, sig=signature, declared=expected, fault=False):
            data = src.read_bytes()
            public.verify(sig, generation + declared + sha(data))
            if generation != context or declared != expected:
                raise ValueError("unapproved generation or digest")
            plain = AESGCM(decrypt_key).decrypt(data[:12], data[12:], generation)
            if sha(plain) != expected:
                raise ValueError("source")
            with TemporaryDirectory(dir=target.parent) as staging:
                partial = Path(staging) / "unverified"
                with partial.open("xb") as out:
                    out.write(plain)
                    out.flush()
                    os.fsync(out.fileno())
                if fault:
                    partial.write_bytes(bytes(len(plain)))
                if sha(partial.read_bytes()) != expected:
                    raise ValueError("destination")
                os.link(partial, target)  # atomic, no replacement
                fd = os.open(target.parent, os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)

        with TemporaryDirectory() as folder:
            base = Path(folder)
            primary, replica, target = (base / n for n in ("primary", "replica", "target"))
            primary.write_bytes(cipher)
            with replica.open("xb") as copy:
                copy.write(primary.read_bytes())
                copy.flush()
                os.fsync(copy.fileno())
            self.assertNotEqual(primary.stat().st_ino, replica.stat().st_ino)
            self.assertEqual(sha(replica.read_bytes()), sha(cipher))
            primary.unlink()  # synthetic file created above, inside isolated CI only
            self.assertFalse(primary.exists())
            for bad in (cipher[:-1], bytes(len(cipher)), cipher + b"x"):
                damaged = base / "damaged"
                damaged.write_bytes(bad)
                with self.assertRaises(InvalidSignature):
                    recover(damaged, target)
            with self.assertRaises(InvalidSignature):
                recover(replica, target, generation=b"generation=1")
            old = b"cf20-exception-lab/v1 generation=1"
            previous = base / "previous"
            old_plain = os.urandom(len(raw))
            iv = os.urandom(12)
            previous.write_bytes(iv + AESGCM(key).encrypt(iv, old_plain, old))
            old_hash = sha(old_plain)
            old_sig = signer.sign(old + old_hash + sha(previous.read_bytes()))
            public.verify(old_sig, old + old_hash + sha(previous.read_bytes()))
            with self.assertRaisesRegex(ValueError, "unapproved generation"):
                recover(previous, target, generation=old, sig=old_sig, declared=old_hash)
            with self.assertRaisesRegex(ValueError, "destination"):
                recover(replica, target, fault=True)
            self.assertFalse(target.exists())
            self.assertEqual(set(base.iterdir()), {previous, replica, damaged})
            with self.assertRaises(InvalidTag):
                recover(replica, target, decrypt_key=os.urandom(32))
            self.assertFalse(target.exists())
            recover(replica, target)
            with self.assertRaises(FileExistsError):
                recover(replica, target)
            self.assertEqual(target.read_bytes(), raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
