"""Build only fresh fictional objects in a disposable repository."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import json


class Snapshot(unittest.TestCase):
    def git(self, *args, data=b""):
        return subprocess.run(["git", *args], cwd=self.tmp.name, input=data,
                              check=True, capture_output=True).stdout.decode().strip()

    def commit(self, value, *parents, message="review"):
        blob = self.git("hash-object", "-w", "--stdin", data=value.encode())
        tree = self.git("mktree", data=f"100644 blob {blob}\tfixture\n".encode())
        args = [arg for p in parents for arg in ("-p", p)]
        return self.git("commit-tree", tree, *args, "-m", message)

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Lab")
        self.candidate = self.commit("candidate")
        self.git("branch", "main", self.candidate)
        self.base = self.commit("clean", self.candidate)
        self.tainted = self.commit("9"*11, self.base)
        self.old = [self.commit(v, self.tainted) for v in ("alpha", "beta")]
        for n, sha in zip(("first", "second"), self.old):
            self.git("branch", n, sha)
        self.new = [self.commit(v, self.base) for v in ("alpha", "beta")]

    def check(self, valid, **changes):
        plan = dict(candidate=self.candidate, base=self.base, before=self.old, after=self.new)
        plan.update(changes)
        initial = self.git("show-ref")
        tool = Path(__file__).with_name("snapshot_review.py").resolve()
        run = subprocess.run([sys.executable, "-IB", str(tool)], cwd=self.tmp.name,
                             input=json.dumps(plan).encode(), capture_output=True)
        self.assertEqual(run.returncode, 0 if valid else 1)
        self.assertEqual(run.stdout, b"STRUCTURE_ONLY\n" if valid else b"")
        self.assertEqual(run.stderr, b"" if valid else b"HOLD\n")
        self.assertEqual(self.git("show-ref"), initial)

    def test_clean_pair(self):
        self.check(True)
        self.assertEqual(self.git("rev-parse", "main"), self.candidate)
        for tip in self.new:
            self.assertNotIn(self.tainted, self.git("rev-list", tip).splitlines())

    def test_base_scan_and_direct_candidate(self):
        direct = [self.commit(v, self.candidate) for v in ("alpha", "beta")]
        self.check(True, base=self.candidate, after=direct)
        bad = [self.commit(v, self.tainted, message="rebuilt") for v in ("alpha", "beta")]
        self.check(False, base=self.tainted, after=bad)
        cleaned = self.commit("clean again", self.tainted)
        before = [self.commit(v, cleaned) for v in ("alpha", "beta")]
        after = [self.commit(v, cleaned, message="proposal") for v in ("alpha", "beta")]
        self.check(False, base=cleaned, before=before, after=after)

    def test_metadata(self):
        original = self.git("cat-file", "commit", self.new[0]) + "\n"
        for label in ("author", "committer"):
            bad = original.replace(label + " Lab", label + " " + "8"*10)
            self.assertNotEqual(original, bad)
            sha = self.git("hash-object", "-t", "commit", "-w", "--stdin", data=bad.encode())
            self.check(False, after=[sha, self.new[1]])
        extra = original.replace("\n\n", "\nextra test\n\n")
        sha = self.git("hash-object", "-t", "commit", "-w", "--stdin", data=extra.encode())
        self.check(False, after=[sha, self.new[1]])

    def test_no_history_shortcuts(self):
        for bad in (self.commit("alpha", self.base, self.tainted),
                    self.commit("alpha", self.tainted, message="new"),
                    self.commit("changed", self.base),
                    self.commit("alpha", self.base, message="9"*10)):
            self.check(False, after=[bad, self.new[1]])
        self.check(False, after=self.new[::-1])
        self.check(False, after=self.old)
        self.check(False, candidate=self.commit("unexpected"))
        self.check(False, base="main")
