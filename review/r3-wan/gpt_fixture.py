"""Offline whole-image recovery exercise. Regular files only; no device paths."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from cold import checksum, copy_checked


class Disk(unittest.TestCase):
    def test_gpt_two_independent_restore_sources(self):
        def run(*args):
            return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            src = root / "original.img"
            with src.open("xb") as f:
                f.truncate(192 << 20)
            run("sgdisk", "-o", "-n1:2048:+40M", "-t1:ef00", "-n2:0:+64M",
                "-t2:8300", "-n3:0:+16M", "-t3:8200", "-n4:0:+48M",
                "-t4:8309", src)
            # Non-sensitive simulated ESP, root, swap and encrypted-partition markers.
            starts = [1, 41, 105, 121]
            with src.open("r+b") as f:
                for i, begin in enumerate(starts):
                    f.seek(begin << 20)
                    f.write(("synthetic partition %s" % i).encode())
                f.flush()
                os.fsync(f.fileno())
            src.chmod(0o400)
            pin = checksum(src)
            copies = [root / n for n in ("primary.img", "reserve.img")]
            for medium in copies:
                copy_checked(src, medium, pin)
            self.assertEqual(3, len({p.stat().st_ino for p in [src, *copies]}))
            for i, medium in enumerate(copies):
                work = root / f"work{i}.img"
                copy_checked(medium, work, pin)
                self.assertEqual(checksum(work), pin)
                self.assertIn("No problems found", run("sgdisk", "-v", work))
                for j, begin in enumerate(starts):
                    self.assertIn(f"First sector: {begin * 2048} ", run("sgdisk", f"-i{j+1}", work))
                # Only damage a work copy. No fallback to mutable historical state.
                work.chmod(0o600)
                with work.open("r+b") as f:
                    f.seek(-512, 2)
                    f.write(bytes(512))
                work.chmod(0o400)
                with self.assertRaises(ValueError):
                    copy_checked(work, root / "denied.img", pin)
                self.assertFalse((root / "denied.img").exists())
                self.assertEqual(checksum(src), pin)
                self.assertEqual(checksum(medium), pin)
                if i == 0:
                    medium.unlink()  # simulate loss of the first synthetic file
            print("GPT-TWO-RESTORES-AND-DAMAGED-BACKUP-HEADER-REJECTION-PASS")
