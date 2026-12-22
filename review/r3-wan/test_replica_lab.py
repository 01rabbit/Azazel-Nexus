"""Disposable synthetic file recovery only. No device or activation path."""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from capacity import GIB, assess


def digest(data):
    return hashlib.sha256(data).digest()


def recover(replica, work, key, public, record, signature, pinned):
    public.verify(signature, record)
    if digest(record) != pinned or len(record) != 66 or record[:2] != b"B1":
        raise ValueError("wrong generation or role")
    work.mkdir()
    scratch = work / "return"
    shutil.copyfile(replica, scratch)
    encrypted = scratch.read_bytes()
    if digest(encrypted) != record[2:34]:
        raise ValueError("ciphertext mismatch")
    raw = key.decrypt(encrypted[:12], encrypted[12:], record[:2])
    if digest(raw) != record[34:]:
        raise ValueError("raw mismatch")
    target = work / "isolated"
    with target.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    if digest(target.read_bytes()) != record[34:]:
        raise ValueError("readback failed")
    return target


class Replica(unittest.TestCase):
    def test_space(self):
        plan = dict(source=1, primary=2, replica=3, scratch=4,
                    space={str(i): dict(usable=n*GIB, reserve=14*GIB)
                           for i, n in [(2,350),(3,350),(4,534)]},
                    raw_bytes=240*GIB, payload_bytes=250*GIB,
                    return_bytes=280*GIB, restore_bytes=240*GIB)
        self.assertEqual(assess(plan, post_sets=2), "SPACE_ONLY")
        self.assertEqual(assess(plan, post_sets=3), "HOLD_RETENTION")
        plan["space"]["3"]["usable"] -= 1
        self.assertEqual(assess(plan, post_sets=2), "HOLD_POST")
        plan["space"]["4"]["usable"] -= 1
        self.assertEqual(assess(plan), "HOLD_PRE")
        del plan["space"]["4"]
        plan["scratch"] = 3
        self.assertEqual(assess(plan), "HOLD_PRE")

    def test_primary_loss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = os.urandom(1024*1024)
            signer = Ed25519PrivateKey.generate()
            key = AESGCM(os.urandom(32))
            nonce = os.urandom(12)
            primary = root / "primary"
            primary.write_bytes(nonce + key.encrypt(nonce, source, b"B1"))
            record = b"B1" + digest(primary.read_bytes()) + digest(source)
            replica = root / "copy"
            shutil.copyfile(primary, replica)
            primary.unlink()
            def attempt(name, doc=record, anchor=digest(record)):
                return recover(replica, root/name, key, signer.public_key(),
                               doc, signer.sign(doc), anchor)
            self.assertEqual(attempt("ok").read_bytes(), source)
            with self.assertRaises(FileExistsError):
                attempt("ok")
            with self.assertRaises(ValueError):
                attempt("stale", anchor=bytes(32))
            for status in (b"O1", b"R1"):
                old = status + record[2:]
                with self.assertRaises(ValueError):
                    attempt(status.decode(), old, digest(old))
            replica.write_bytes(replica.read_bytes()[:-1])
            with self.assertRaises(ValueError):
                attempt("short")
            self.assertFalse((root/"short"/"isolated").exists())
