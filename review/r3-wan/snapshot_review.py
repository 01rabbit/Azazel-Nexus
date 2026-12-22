"""Offline structural check only. Does not create commits, push or update refs."""
import json
import re
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from private_check import git, safe, inspect_range
sys.path.pop(0)


def metadata(headers):
    lines = headers.splitlines()
    exact(len(lines) == 4)
    exact(lines[0].startswith(b"tree ") and lines[1].startswith(b"parent "))
    for prefix, line in zip((b"author ", b"committer "), lines[2:]):
        exact(line.startswith(prefix))
        identity, when, zone = line[len(prefix):].rsplit(b" ", 2)
        exact(re.fullmatch(rb"[^<>]+ <[^<>]+>", identity))
        exact(safe(identity))
        exact(re.fullmatch(rb"[0-9]{1,11}", when))
        exact(re.fullmatch(rb"[+-](?:0[0-9]|1[0-4])[0-5][0-9]", zone))


def exact(ok):
    if not ok:
        raise ValueError("unverified")


def verify(plan):
    """Check a pair of independently reviewed snapshot objects, never approve them."""
    exact(type(plan) is dict and set(plan) == {"candidate", "base", "before", "after"})
    base, candidate = plan["base"], plan["candidate"]
    old, new = plan["before"], plan["after"]
    exact(type(old) is list and type(new) is list and len(old) == len(new) == 2)
    ids = [base, candidate, *old, *new]
    exact(all(type(x) is str and re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", x) for x in ids))
    exact(len(set(ids)) == len(ids) - int(base == candidate))
    exact(git("rev-parse", "--is-shallow-repository").strip() == b"false")
    for oid in ids:
        exact(git("cat-file", "-t", oid).strip() == b"commit")
    exact(git("rev-parse", "--verify", "refs/heads/main").strip() == candidate.encode())
    git("merge-base", "--is-ancestor", candidate, base)
    if base != candidate:
        exact(inspect_range(candidate, base))
    for original, proposal in zip(old, new):
        git("merge-base", "--is-ancestor", base, original)
        # No second parent or hidden history. Check literal commit headers too.
        obj = git("cat-file", "commit", proposal)
        headers, body = obj.split(b"\n\n", 1)
        exact([line for line in headers.splitlines() if line.startswith(b"parent ")]
              == [b"parent " + base.encode()])
        metadata(headers)
        exact(safe(body))
        exact(git("rev-list", "--parents", "-1", proposal).split()
              == [proposal.encode(), base.encode()])
        exact(git("rev-parse", original + "^{tree}") ==
              git("rev-parse", proposal + "^{tree}"))
        exact(git("merge-base", original, proposal).strip() == base.encode())
    return "STRUCTURE_ONLY"


def unique(pairs):
    d = {}
    for k, v in pairs:
        exact(k not in d)
        d[k] = v
    return d


if __name__ == "__main__":
    try:
        data = sys.stdin.buffer.read(4097)
        exact(len(data) <= 4096)
        print(verify(json.loads(data, object_pairs_hook=unique)))
    except Exception:
        print("HOLD", file=sys.stderr)
        sys.exit(1)
