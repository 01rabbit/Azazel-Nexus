"""Fail closed on likely raw inventory in staged Git objects or draft text.
Read-only, no network. Never quote input, filenames, or Git errors.
"""
import os
import re
import subprocess
import sys
import unicodedata

LIMIT = 2 << 20
HASH = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40})(?![0-9a-f])", re.I)
NUMBER = re.compile(r"[0-9]{6,}|0x[0-9a-f]{5,}", re.I)
DETAIL = re.compile(
    r"(?:serial(?: number)?|wwn|partuuid|disk uuid|volume uuid)\s*[:=]\s*\S"
    r"|/dev/(?:disk/by-id|r?disk\d|nvme\d|sd[a-z]\d)"
    r"|/Users/[^/\s]+/|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    r"|\d+(?:[.,]\d+)\s*(?:[KMGT]i?B|バイト)"
    r"|(?:LBA|sector|start|offset|開始セクター)\s*[:=]?\s*\d{3,}", re.I)


def safe(blob):
    if len(blob) > LIMIT or b"\0" in blob:
        return False
    text = unicodedata.normalize("NFKC", blob.decode("utf-8"))
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    if DETAIL.search(text):
        return False
    text = HASH.sub(lambda m: " " if re.search("[a-f]", m[0], re.I) else m[0], text)
    text = re.sub(r"(?<=\d)[,_ '\t\u2019]+(?=\d)", "", text)
    # Grouped digits can span Markdown table cells, lines or locale dots.
    text = re.sub(r"(?<=\d)[.|\s]+(?=\d{3}(?!\d))", "", text)
    return not NUMBER.search(text)


def git(*args):
    return subprocess.run(["git", "--no-pager", "--no-optional-locks", *args],
                          check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={**os.environ, "GIT_NO_LAZY_FETCH": "1",
                               "GIT_NO_REPLACE_OBJECTS": "1"}).stdout


def staged():
    if git("ls-files", "--unmerged", "-z"):
        return False
    raw = git("diff", "--cached", "--raw", "-z", "--no-renames", "--no-ext-diff",
              "--no-textconv", "--no-abbrev", "--diff-filter=ACMTUXB")
    items = raw.split(b"\0")
    if items.pop() or len(items) % 2:
        return False
    for header, name in zip(items[::2], items[1::2]):
        _, mode, _, oid, status = header.split()
        if mode not in (b"100644", b"100755") or status not in (b"A", b"M", b"T"):
            return False
        if not safe(name) or int(git("cat-file", "-s", oid)) > LIMIT:
            return False
        if not safe(git("cat-file", "blob", oid)):
            return False
    return True


def inspect_range(base, tip):
    # Explicit object IDs only. No revision expressions supplied by callers.
    for oid in (base, tip):
        if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", oid):
            return False
        if git("cat-file", "-t", oid) != b"commit\n":
            return False
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        return False
    git("merge-base", "--is-ancestor", base, tip)
    commits = git("rev-list", "--parents", base + ".." + tip).splitlines()
    if not commits:
        return False
    for entry in commits:
        commit, *parents = entry.split()
        if not safe(git("show", "-s", "--format=%B", commit)):
            return False
        # Every parent edge matters, including merge resolutions and deleted blobs.
        for parent in parents or [None]:
            pair = [parent, commit] if parent else ["--root", commit]
            raw = git("diff-tree", "--raw", "-r", "--no-commit-id", "-z",
                      "--no-renames", "--no-abbrev", "--no-ext-diff", *pair)
            items = raw.split(b"\0")
            if items.pop() or len(items) % 2:
                return False
            for header, name in zip(items[::2], items[1::2]):
                if not safe(name):
                    return False
                old, new, left, right, _ = header.split()
                for mode, oid in ((old[1:], left), (new, right)):
                    if mode == b"000000":
                        continue
                    if mode not in (b"100644", b"100755"):
                        return False
                    if int(git("cat-file", "-s", oid)) > LIMIT:
                        return False
                    if not safe(git("cat-file", "blob", oid)):
                        return False
    return True


def main(argv):
    try:
        if argv == ["--stdin"]:
            passed = safe(sys.stdin.buffer.read(LIMIT + 1))
        elif argv == ["--staged"]:
            passed = staged()
        elif len(argv) == 3 and argv[0] == "--range":
            passed = inspect_range(*argv[1:])
        else:
            return 2
    except Exception:
        passed = False
    if not passed:
        print("HOLD: private review required", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
