import unittest
from gates import CANDIDATE, PRE, POST, review


class Evidence(unittest.TestCase):
    def test_candidate(self):
        self.assertEqual(CANDIDATE, "c6594f5df3f328d6ae2ec34f2d2802d9f456b42b")
        for old in ("b19461f732a33b5f9f16a27adf6128be12ab25f2", "99b6e81cebf7b3898cc3aef6d95cf9817de42bee"):
            with self.assertRaises(ValueError):
                review(old, 18, 18, dict.fromkeys(PRE | POST, True), booted=True)

    def test_missing_and_false(self):
        for boot in (False, True):
            keys = PRE | POST if boot else PRE
            def run(e):
                return review(CANDIDATE, 0, 18 if boot else 0, e, booted=boot)
            run(dict.fromkeys(keys, True))
            for k in keys:
                with self.subTest(key=k):
                    for value in (False, 1, None, "yes"):
                        with self.assertRaises(ValueError):
                            run(dict.fromkeys(keys, True) | {k: value})
                    with self.assertRaises(ValueError):
                        run(dict.fromkeys(keys - {k}, True))

    def test_partial_or_stale(self):
        evidence = dict.fromkeys(PRE, True)
        review(CANDIDATE, 18, 18, evidence)
        for count in range(1, 18):
            with self.assertRaises(ValueError):
                review(CANDIDATE, count, count, evidence)
        for args in [("old", 0, 0), (CANDIDATE, 18, 0), (CANDIDATE, False, 0)]:
            with self.assertRaises(ValueError):
                review(*args, evidence)


class Interrupted(unittest.TestCase):
    def test_recovery(self):
        from gates import recovery
        args = dict(booted=False, floor="unchanged", prefix=True, state_same=True)
        for changes, expected in [
            ({}, "discard-unbooted-work-copy"),
            (dict(booted=True), "preserve-current-state"),
            (dict(state_same=False), "preserve-current-state"),
            (dict(floor="advanced"), "forward-only"),
            (dict(floor="unknown"), "isolate"), (dict(prefix=False), "isolate")]:
            self.assertEqual(recovery(**(args | changes)), expected)

    def test_copy(self):
        from cold import copy_checked, checksum
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            src, saved, trial = [root / n for n in ("original.img", "saved.img", "trial.img")]
            src.write_bytes(b"synthetic" * 600000)
            pin = checksum(src)
            with self.assertRaises(ValueError):
                copy_checked(src, saved, pin)
            src.chmod(0o400)
            with self.assertRaises(ValueError):
                copy_checked(src, src, pin)
            with self.assertRaises(InterruptedError):
                copy_checked(src, saved, pin, interrupt=True)
            self.assertFalse(saved.exists())
            with self.assertRaises(FileExistsError):
                copy_checked(src, saved, pin)
            saved.with_suffix(".partial").unlink()
            trial.symlink_to(saved)
            with self.assertRaises(ValueError):
                copy_checked(src, trial, pin)
            trial.unlink()
            copy_checked(src, saved, pin)
            with self.assertRaises(ValueError):
                copy_checked(src, saved, pin)
            saved.chmod(0o600)
            saved.write_bytes(b"damaged")
            saved.chmod(0o400)
            with self.assertRaises(ValueError):
                copy_checked(saved, trial, pin)
            self.assertEqual(checksum(src), pin)
            self.assertFalse(trial.exists())

    def test_dependencies(self):
        from checks import HOLD, dependencies
        args = [HOLD, HOLD, "[::]:22 (Stream)", "br0"]
        dependencies(*args)
        for i in range(len(args)):
            bad = args.copy()
            bad[i] = ""
            with self.assertRaises(ValueError):
                dependencies(*bad)
