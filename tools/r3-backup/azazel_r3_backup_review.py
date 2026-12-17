"""R3 synthetic review kit. Trusted fixtures only, in a disposable Linux sandbox."""
import datetime as dt
import hashlib
import hmac
import io
import json
import os
import secrets
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

VERSION = "0.7.1-review"
SECURITY_FIELDS = ("generation", "approval_seq", "security_epoch", "time_floor")
LIMIT = 16 * 1024 * 1024
PROTECTED = ("/etc/azazel/commissioning", "/var/lib/azazel/secrets",
             "/var/lib/azn-data", "/run", "/data", "/proc", "/sys", "/dev")
STEPS = ("PLANNED", "CAPTURING", "CAPTURED", "VERIFYING", "VERIFIED",
         "RESTORE_TESTED", "READY")


class Blocked(ValueError):
    """Review check failed. Never implies permission to change a machine."""


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def advance(state, target):
    normal = state in STEPS[:-1] and target == STEPS[STEPS.index(state) + 1]
    failed = (state == "CAPTURING" and target == "INCOMPLETE") or (
        state in STEPS[3:] and target == "INVALID")
    require(normal or failed, "state transition")
    return target


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(document):
    return sha(json.dumps(document, sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode())


def check_scope(root, mounts=()):
    """Return mandatory top-level exclusions for a logical fixture tree."""
    path = PurePosixPath(root)
    require(path.anchor == "/" and len(path.parts) > 1 and ".." not in path.parts, "root")
    exclusions = set()
    for protected in map(PurePosixPath, PROTECTED):
        require(not path.is_relative_to(protected), "protected tree")
        if protected.is_relative_to(path):
            require(str(path) in ("/var/lib/azazel", "/etc/azazel"), "broad parent")
            exclusions.add(str(protected.relative_to(path)))
    for raw in mounts:
        mount = PurePosixPath(raw)
        require(mount.anchor == "/" and ".." not in mount.parts, "mount path")
        if mount.is_relative_to(path):
            require(str(mount.relative_to(path)) in exclusions, "mount")
    return tuple(sorted(exclusions))


def check_policy(installed, packaged):
    require(bool(installed) and hmac.compare_digest(installed, packaged), "policy drift")


def delta(old, new):
    return dict(added=sorted(new.keys() - old.keys()), missing=sorted(old.keys() - new.keys()),
                changed=sorted(k for k in old.keys() & new.keys() if old[k] != new[k]))


def ledger(segments):
    """Preserve exact JSONL bytes across ordered segments. No product signature check."""
    rows = []
    for segment in segments:
        for line in segment.splitlines(keepends=True):
            require(line.endswith(b"\n"), "partial row")
            entry = json.loads(line)
            require(isinstance(entry, dict) and
                    {"sequence", "event_hash", "event", "previous_hash"} <= entry.keys(),
                    "schema")
            n, current = entry["sequence"], entry["event_hash"]
            require(type(n) is int and n >= 0 and isinstance(current, str) and current, "row")
            if rows:
                require(n == rows[-1][0] + 1 and entry["previous_hash"] == rows[-1][1],
                        "ledger chain")
            rows.append((n, current, sha(line)))
    return rows


def retained(*snapshots):
    require(len(snapshots) >= 2 and snapshots[0], "missing baseline")
    for old, new in zip(snapshots, snapshots[1:]):
        require(new[:len(old)] == old, "history changed")


def security(*states):
    require(len(states) >= 2, "missing security snapshot")
    for key in SECURITY_FIELDS:
        values = [s.get(key) for s in states]
        require(all(type(n) is int and n >= 0 for n in values), "numeric field")
        require(values == sorted(values), "rollback")


def approval(expires, now):
    expiry = dt.datetime.fromisoformat(expires)
    require(expiry.utcoffset() is not None and now.utcoffset() is not None and
            expiry > now, "expiry")


def recovery_review(*, states, history, expected, enabled, compatible, audit_ok, interrupted):
    require(compatible is True and audit_ok is True and interrupted is False, "review blocked")
    require(len(states) == len(history) == 3, "need backup, live and restored views")
    security(*states)
    retained(*history)
    require(set(expected) == set(enabled), "unit drift")


def inventory(root, exclusions=()):
    result = {}

    def visit(p):
        if str(p.relative_to(root)) in exclusions:
            return
        s = p.lstat()
        row = dict(uid=s.st_uid, gid=s.st_gid, mode=s.st_mode,
                   attrs={k: sha(os.getxattr(p, k, follow_symlinks=False))
                          for k in os.listxattr(p, follow_symlinks=False)})
        result[str(p.relative_to(root))] = row
        if stat.S_ISREG(s.st_mode):
            require(s.st_size <= LIMIT and s.st_nlink == 1, "file limits")
            row["sha256"] = sha(p.read_bytes())
        elif stat.S_ISDIR(s.st_mode):
            for child in p.iterdir():
                visit(child)
        elif stat.S_ISLNK(s.st_mode):
            row["target"] = os.readlink(p)
        else:
            raise Blocked("special file")
        require(p.lstat().st_ctime_ns == s.st_ctime_ns, "concurrent write")

    visit(root)
    return result


def inspect_tar(data, exclusions=()):
    try:
        _inspect_tar(data, exclusions)
    except (tarfile.TarError, EOFError) as exc:
        raise Blocked("invalid tar") from exc


def _inspect_tar(data, exclusions):
    require(0 < len(data) <= LIMIT, "size")
    names, leaves = set(), set()
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            require(not name.is_absolute() and ".." not in name.parts and
                    "\\" not in member.name and name not in names, "path")
            require(len(names) < 2048 and (name.parts or member.isdir()), "members")
            require(not (name.parts and name.parts[0] in exclusions), "excluded member")
            names.add(name)
            require(not member.mode & 0o4000 and
                    (member.isdir() or not member.mode & 0o2000), "mode")
            require(member.isdir() or member.isfile() or member.issym(), "type")
            require(0 <= member.size <= LIMIT and (member.isfile() or not member.size), "size")
            total += member.size
            require(total <= LIMIT, "expanded size")
            if not member.isdir():
                leaves.add(name)
            if member.issym():
                link = PurePosixPath(member.linkname)
                require(link.parts and not link.is_absolute() and ".." not in link.parts
                        and "\\" not in member.linkname, "symlink")
    require(names and all(leaves.isdisjoint(n.parents) for n in names), "ancestor")


def tool(args, data=b"", fds=()):
    # Small locally generated fixtures only. Never pass arbitrary external archives.
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            pass_fds=fds, timeout=60, check=False,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    require(result.returncode == 0, args[0] + " failed")
    require(len(result.stdout) <= LIMIT, "tool output limit")
    return result.stdout


def crypt(home, data, password, decrypt=False):
    require(16 <= len(password) <= 256 and b"\n" not in password and b"\0" not in password,
            "password")
    read, write = os.pipe()
    try:
        with os.fdopen(write, "wb") as pipe:
            pipe.write(password + b"\n")
        args = ["gpg", "--homedir", str(home), "--no-options", "--batch", "--no-tty",
                "--pinentry-mode", "loopback", "--passphrase-fd", str(read),
                "--no-symkey-cache", "--output", "-"]
        args += ["--decrypt"] if decrypt else ["--symmetric", "--cipher-algo", "AES256",
                                                "--compress-algo", "none"]
        return tool(args, data, (read,))
    finally:
        os.close(read)


class Sandbox(tempfile.TemporaryDirectory):
    """Uses only a fresh temporary workspace and ephemeral test credentials."""

    def __init__(self, *, logical_root="/mock/fixture"):
        self.exclusions = check_scope(logical_root)
        super().__init__(prefix="r3-review-")
        self.root = Path(self.name)
        self.source = self.root / "fixture"
        self.stage = self.root / "restored"
        self.home = self.root / "gnupg"
        self.home.mkdir(mode=0o700)
        self.source.mkdir(mode=0o700)
        self.password = secrets.token_hex(32).encode()
        self.ident = secrets.token_hex(16)
        self.sample = self.source / "mock-service"
        self.sample.write_bytes(b"synthetic runtime\n")
        self.sample.chmod(0o750)
        (self.source / "current").symlink_to("mock-service")

    def capture(self):
        baseline = inventory(self.source, self.exclusions)
        raw = tool(["tar", "-cf", "-", "--format=pax", "--acls", "--xattrs",
                    "--numeric-owner", "--one-file-system", "--xattrs-include=*",
                    "--anchored", *("--exclude=./" + name for name in self.exclusions),
                    "-C", str(self.source), "."])
        inspect_tar(raw, self.exclusions)
        encrypted = crypt(self.home, tool(["zstd", "-q", "-c"], raw), self.password)
        require(inventory(self.source, self.exclusions) == baseline, "capture drift")
        manifest = dict(version=VERSION, identity=self.ident, inventory=baseline,
                        archive=sha(raw), encrypted=sha(encrypted))
        return manifest, encrypted, fingerprint(manifest)

    def restore(self, manifest, encrypted, trusted):
        require(hmac.compare_digest(fingerprint(manifest), trusted), "manifest")
        require(manifest["identity"] == self.ident and manifest["version"] == VERSION, "identity")
        require(sha(encrypted) == manifest["encrypted"], "ciphertext")
        compressed = crypt(self.home, encrypted, self.password, decrypt=True)
        raw = tool(["zstd", "-q", "-dc"], compressed)
        require(sha(raw) == manifest["archive"], "plaintext")
        inspect_tar(raw, self.exclusions)
        self.stage.mkdir(mode=0o700)
        # Root-only ownership replay is for disposable synthetic fixtures.
        ownership = ["--same-owner"] if os.geteuid() == 0 else []
        tool(["tar", "-xf", "-", "--acls", "--xattrs", "--same-permissions",
              "--numeric-owner", "--xattrs-include=*", *ownership,
              "--keep-old-files", "-C", str(self.stage)], raw)
        require(inventory(self.stage) == manifest["inventory"], "restore drift")
