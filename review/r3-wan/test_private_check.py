from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


class Privacy(unittest.TestCase):
    def check(self, ok, data=None, revisions=None):
        script = Path(__file__).resolve().with_name("private_check.py")
        mode = "--staged" if data is None else "--stdin"
        p = subprocess.run([sys.executable, "-IB", str(script), *(["--range", *revisions] if revisions else [mode])], input=data,
                           capture_output=True, cwd=self.tmp.name)
        self.assertEqual(p.returncode, 0 if ok else 1)
        self.assertEqual(p.stdout, b"")
        self.assertEqual(p.stderr, b"" if ok else b"HOLD: private review required\n")

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def git(self, *args):
        subprocess.run(["git", *args], check=True, cwd=self.tmp.name, capture_output=True)

    def test_drafts(self):
        for s in ["7"*9, "123,456,789", "１２３＿４５６", "123\u200b456",
                  "serial: example", "LBA 768", "12.3 GB", "0xabcdef",
                  "7"*40, "12\u202f345\u202f678", "/dev/disk/by-id/dummy"]:
            self.check(False, s.encode())
        for data in [b"\xff", b"text\0data", b"a"*((2<<20)+1)]:
            self.check(False, data)
        self.check(True, b"synthetic CI passed")
        self.check(True, b"sha256 " + b"a1"*32)

    def test_grouped_drafts(self):
        for gap in (".", "\r\n", "\n", " | ", "\n| ", "．", ".\n"):
            with self.subTest(gap=repr(gap)):
                self.check(False, gap.join(["321", "654", "987"]).encode())
        for ordinary in (b"3.14", b"v0.10.0-alpha.1", b"12 | 34", b"7\n8"):
            self.check(True, ordinary)

    def test_index_not_worktree(self):
        self.check(False)
        self.git("init", "-q")
        f = Path(self.tmp.name) / "fixture"
        f.write_text("9"*10)
        self.git("add", "fixture")
        f.write_text("draft")
        self.check(False)
        self.git("add", "fixture")
        f.write_text("9"*10)
        self.check(True)
        f.unlink()
        f.symlink_to("missing")
        self.git("add", "fixture")
        self.check(False)

    def test_history(self):
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        f = Path(self.tmp.name) / "draft"
        def commit(text, message="lab"):
            f.write_text(text)
            self.git("add", "draft")
            self.git("commit", "-qm", message)
            return subprocess.check_output(["git", "rev-parse", "HEAD"],
                                           cwd=self.tmp.name).decode().strip()
        base = commit("first")
        self.git("branch", "candidate", base)
        clean = commit("second")
        self.check(True, revisions=(base, clean))
        tainted = commit("7"*10)
        fixed = commit("second")
        self.check(False, revisions=(base, fixed))
        self.check(False, revisions=(tainted, fixed))
        self.check(False, revisions=(fixed, base))
        self.check(False, revisions=(base, "HEAD"))
        message = commit("third", "8"*12)
        self.check(False, revisions=(fixed, message))
        pin = subprocess.check_output(["git", "rev-parse", "candidate"],
                                      cwd=self.tmp.name).decode().strip()
        self.assertEqual(pin, base)

    def test_filename(self):
        self.git("init", "-q")
        name = "x\n" + "8"*8
        (Path(self.tmp.name) / name).write_text("safe")
        self.git("add", name)
        self.check(False)


if __name__ == "__main__":
    unittest.main()
