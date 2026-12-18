"""R3 synthetic review kit. Trusted fixtures only, in a disposable Linux sandbox."""
import datetime as dt
import errno
import hashlib
import hmac
import io
import json
import os
import secrets
import selectors
import shutil
import time
from contextlib import ExitStack, contextmanager
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

VERSION = "0.10.0-review"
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


MANIFEST_LIMIT = 8 * 1024 * 1024
MAX_MEMBERS = 8192
MAX_DEPTH = 128
CHUNK = 256 * 1024


def sha(data):
    if isinstance(data, bytes):
        return hashlib.sha256(data).hexdigest()
    digest = hashlib.sha256()
    while chunk := data.read(CHUNK):
        digest.update(chunk)
    return digest.hexdigest()


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()


def fingerprint(document):
    return sha(canonical(document))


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


def inventory(root, exclusions=(), *, byte_limit=None):
    result = {}
    total = 0

    def visit(p):
        nonlocal total
        if str(p.relative_to(root)) in exclusions:
            return
        require(len(p.relative_to(root).parts) <= MAX_DEPTH, "depth")
        require(len(result) < MAX_MEMBERS, "members")
        s = p.lstat()
        row = dict(uid=s.st_uid, gid=s.st_gid, mode=s.st_mode,
                   attrs={k: sha(os.getxattr(p, k, follow_symlinks=False))
                          for k in os.listxattr(p, follow_symlinks=False)})
        result[str(p.relative_to(root))] = row
        if stat.S_ISREG(s.st_mode):
            require(s.st_nlink == 1, "file limits")
            total += s.st_size
            require(byte_limit is None or total <= byte_limit, "file budget")
            with p.open("rb") as stream:
                row["sha256"] = sha(stream)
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


def inspect_tar(data, exclusions=(), *, budget=None, links=None, expected=None):
    try:
        _inspect_tar(data, exclusions, LIMIT if budget is None else budget, links, expected)
    except (tarfile.TarError, EOFError) as exc:
        raise Blocked("invalid tar") from exc


def _inspect_tar(data, exclusions, budget, links, expected):
    stream = io.BytesIO(data) if isinstance(data, bytes) else data
    size = stream.seek(0, os.SEEK_END)
    require(0 < size <= budget, "size")
    stream.seek(0)
    names, leaves = set(), set()
    excluded = {PurePosixPath(x) for x in exclusions}
    total = 0
    with tarfile.open(fileobj=stream, mode="r:") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            require(len(name.parts) <= MAX_DEPTH, "depth")
            require(not name.is_absolute() and ".." not in name.parts and
                    "\\" not in member.name and name not in names, "path")
            require(len(names) < MAX_MEMBERS and (name.parts or member.isdir()), "members")
            require(name not in excluded and excluded.isdisjoint(name.parents), "excluded member")
            if expected is not None:
                row = expected.get(str(name))
                require(row is not None, "unexpected member")
                mode = row["mode"]
                require((member.isdir() and stat.S_ISDIR(mode)) or
                        (member.isfile() and stat.S_ISREG(mode)) or
                        (member.issym() and stat.S_ISLNK(mode)
                         and row.get("target") == member.linkname), "member mismatch")
            names.add(name)
            require(not member.mode & 0o4000 and
                    (member.isdir() or not member.mode & 0o2000), "mode")
            require(member.isdir() or member.isfile() or member.issym(), "type")
            require(0 <= member.size <= budget and (member.isfile() or not member.size), "size")
            total += member.size
            require(total <= budget, "expanded size")
            if not member.isdir():
                leaves.add(name)
            if member.issym():
                if links is not None:
                    require(links.get(str(name)) == member.linkname, "unapproved symlink")
                    continue
                link = PurePosixPath(member.linkname)
                require(link.parts and not link.is_absolute() and ".." not in link.parts
                        and "\\" not in member.linkname, "symlink")
    if expected is not None:
        require(set(map(str, names)) == set(expected), "missing member")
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
        # mountinfo reports canonical paths. Resolve the parent before creation
        # so paths used by the scan, tar and TemporaryDirectory cleanup agree.
        parent = Path(tempfile.gettempdir()).resolve(strict=True)
        super().__init__(prefix="r3-review-", dir=str(parent))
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
        # Legacy GPG tests only. Reject large fixtures before buffering tar.
        baseline = inventory(self.source, self.exclusions, byte_limit=LIMIT)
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


def _pump(args, dest, budget, timeout):
    """Drain GNU tar into a private file. Never accept partial process output."""
    end = time.monotonic() + timeout
    digest = hashlib.sha256()
    size = 0
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, bufsize=0,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc:
        try:
            with selectors.DefaultSelector() as events:
                events.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    left = end - time.monotonic()
                    require(left > 0 and events.select(left), "capture timeout")
                    chunk = proc.stdout.read(CHUNK)
                    if not chunk:
                        break
                    size += len(chunk)
                    require(size <= budget, "archive budget")
                    try:
                        require(dest.write(chunk) == len(chunk), "short write")
                    except OSError as exc:
                        raise Blocked("write failed") from exc
                    digest.update(chunk)
            require(proc.wait(timeout=max(0, end - time.monotonic())) == 0, "tar failed")
        except subprocess.TimeoutExpired as exc:
            raise Blocked("capture timeout") from exc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    try:
        dest.flush()
        os.fsync(dest.fileno())
    except OSError as exc:
        raise Blocked("write failed") from exc
    return size, digest.hexdigest()


@contextmanager
def _private_output(path, *, buffering=-1):
    with path.open("xb", buffering=buffering) as stream:
        os.fchmod(stream.fileno(), 0o600)
        yield stream


@contextmanager
def _pair_fd(base, directory):
    """Pin all directory components below the private fixture root."""
    with ExitStack() as stack:
        parent = None
        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
            for part in (base, *directory.relative_to(base).parts):
                require(part != "..", "pair directory")
                parent = os.open(part, flags, dir_fd=parent)
                stack.callback(os.close, parent)
                info = os.fstat(parent)
                require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                        "directory permissions")
            require(set(os.listdir(parent)) == {"manifest.json", "R.tar", "S.tar"},
                    "pair contents")
        except OSError as exc:
            raise Blocked("pair directory") from exc
        yield parent


@contextmanager
def _private_input(parent, name, label):
    """No path re-open, symlink following or blocking on substituted FIFOs."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except OSError as exc:
        raise Blocked(label + " type") from exc
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, label + " type")
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                label + " permissions")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            yield stream, info
    finally:
        os.close(fd)


STATE_ROOTS = ("/etc/azazel", "/var/lib/azazel", "/var/lib/private/azazel/lure")


def _check_roles(roots):
    runtime, state = PurePosixPath(roots["R"]), PurePosixPath(roots["S"])
    for root in (runtime, state):
        check_scope(str(root))
    for protected in (state, *map(PurePosixPath, STATE_ROOTS)):
        require(not runtime.is_relative_to(protected) and
                not protected.is_relative_to(runtime), "state overlap")


class StreamPair:
    """Mock the inside of an unlocked LUKS2 volume with disposable data only."""

    def __init__(self, *, runtime_root="/mock/runtime", state_root="/var/lib/azazel",
                 target_commit=None):
        require(target_commit is None or (isinstance(target_commit, str)
                and len(target_commit) == 40
                and all(c in "0123456789abcdef" for c in target_commit)), "target commit")
        self.target_commit = target_commit
        self.roots = {"R": str(PurePosixPath(runtime_root)), "S": str(PurePosixPath(state_root))}
        _check_roles(self.roots)
        self.runtime = Sandbox(logical_root=runtime_root)
        self.state = Sandbox(logical_root=state_root)
        self.volume = self.runtime.root / "mock-volume"
        self.volume.mkdir(mode=0o700)
        self.identity = secrets.token_hex(16)

    def cleanup(self):
        self.state.cleanup()
        self.runtime.cleanup()

    def _sets(self):
        return (("R", self.runtime), ("S", self.state))

    def _context(self):
        _check_roles(self.roots)
        exclusions = {}
        for role, box in self._sets():
            current = check_scope(self.roots[role])
            require(current == box.exclusions, "scope drift")
            exclusions[role] = list(current)
        return dict(roots=self.roots.copy(), exclusions=exclusions, target=self.target_commit)

    def _guard(self):
        """Additional layout checks in specialized synthetic profiles."""

    def _links(self, role):
        return None

    def _capture_context(self):
        return self._context()

    def _verify_context(self, context):
        require(context == self._context(), "logical roots or target")

    def preflight(self, *, budget):
        """Read metadata only. A lower bound cannot predict PAX header sizes."""
        context = self._capture_context()
        self._guard()
        require(type(budget) is int and budget > 0, "budget")
        report = {}
        placeholder = "0" * 64
        skeleton = dict(version=VERSION, identity=self.identity, context=context,
                        captured_at="2000-01-01T00:00:00.000000+00:00", sets={})
        for role, box in self._sets():
            stats = dict(members=0, payload=0, blocks=0, hardlinks=0, inventory_bytes=2)

            def count(path):
                if str(path.relative_to(box.source)) in box.exclusions:
                    return
                require(len(path.relative_to(box.source).parts) <= MAX_DEPTH, "depth")
                info = path.lstat()
                # Empty JSON object already accounts for braces. Hashes are
                # fixed-width ASCII. No file payload or xattr value is read.
                row = dict(uid=info.st_uid, gid=info.st_gid, mode=info.st_mode,
                           attrs={key: placeholder for key in
                                  os.listxattr(path, follow_symlinks=False)})
                if stat.S_ISREG(info.st_mode):
                    row["sha256"] = placeholder
                elif stat.S_ISLNK(info.st_mode):
                    row["target"] = os.readlink(path)
                key = str(path.relative_to(box.source))
                stats["inventory_bytes"] += len(canonical({key: row})) - 2
                if stats["members"]:
                    stats["inventory_bytes"] += 1
                stats["members"] += 1
                stats["blocks"] += 1
                if stat.S_ISDIR(info.st_mode):
                    with os.scandir(path) as entries:
                        for entry in entries:
                            count(Path(entry.path))
                elif stat.S_ISREG(info.st_mode):
                    stats["payload"] += info.st_size
                    stats["hardlinks"] += int(info.st_nlink != 1)
                    stats["blocks"] += (info.st_size + 511) // 512
                else:
                    require(stat.S_ISLNK(info.st_mode), "special file")

            count(box.source)
            # GNU tar default blocking factor is 20, plus two end blocks.
            stats["minimum"] = ((stats.pop("blocks") + 2 + 19) // 20) * 10240
            report[role] = stats
            skeleton["sets"][role] = dict(size=stats["minimum"], digest=placeholder,
                                          inventory={})
        manifest_min = len(canonical(skeleton)) + sum(
            row["inventory_bytes"] - 2 for row in report.values())
        needed = sum(row["minimum"] for row in report.values())
        free = shutil.disk_usage(self.volume).free
        problems = []
        for role, row in report.items():
            if row["members"] > MAX_MEMBERS:
                problems.append(role + " members")
            if row["hardlinks"]:
                problems.append(role + " hardlinks")
        if needed > budget:
            problems.append("archive budget")
        if manifest_min > MANIFEST_LIMIT:
            problems.append("manifest size")
        if needed + manifest_min > free:
            problems.append("available space")
        return dict(sets=report, minimum=needed, manifest_minimum=manifest_min,
                    free=free, problems=problems)

    def capture(self, *, budget, timeout=300):
        """Total budget covers both tar files including padding and metadata."""
        require(type(budget) is int and budget > 0, "budget")
        manifest = dict(version=VERSION, identity=self.identity, context=self._capture_context(),
                        captured_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds"), sets={})
        ready = self.volume / "pair"
        require(not os.path.lexists(ready), "existing pair")
        plan = self.preflight(budget=budget)
        require(not plan["problems"], ", ".join(plan["problems"]))
        with tempfile.TemporaryDirectory(dir=self.volume) as tmp:
            pending = Path(tmp) / "pending"
            pending.mkdir(mode=0o700)
            for role, box in self._sets():
                self._guard()
                baseline = inventory(box.source, box.exclusions, byte_limit=budget)
                args = ["tar", "-cf", "-", "--format=pax", "--acls", "--xattrs",
                        "--numeric-owner", "--one-file-system", "--xattrs-include=*",
                        "--anchored", "--no-wildcards", *("--exclude=./" + n for n in box.exclusions),
                        "-C", str(box.source), "."]
                try:
                    with _private_output(pending / (role + ".tar"), buffering=0) as dest:
                        size, digest = _pump(args, dest, budget, timeout)
                except OSError as exc:
                    if exc.errno not in (errno.ENOSPC, errno.EDQUOT, errno.EIO):
                        raise
                    raise Blocked("write failed") from exc
                manifest["sets"][role] = dict(size=size, digest=digest, inventory=baseline)
                budget -= size
            self._guard()
            for role, box in self._sets():
                require(inventory(box.source, box.exclusions) ==
                        manifest["sets"][role]["inventory"], "capture drift")
            encoded = canonical(manifest)
            require(len(encoded) <= MANIFEST_LIMIT, "manifest size")
            trusted = sha(encoded)
            try:
                with _private_output(pending / "manifest.json") as output:
                    require(output.write(encoded) == len(encoded), "short write")
                    output.flush()
                    os.fsync(output.fileno())
            except OSError as exc:
                raise Blocked("write failed") from exc
            with self._checked(pending, manifest, trusted):
                pass
            self._guard()
            pending.rename(ready)
        return manifest, trusted

    @staticmethod
    def _read_manifest(parent, trusted):
        require(isinstance(trusted, str) and len(trusted) == 64 and
                all(c in "0123456789abcdef" for c in trusted), "manifest trust")
        try:
            with _private_input(parent, "manifest.json", "manifest") as (src, info):
                require(0 < info.st_size <= MANIFEST_LIMIT, "manifest size")
                raw = src.read(info.st_size + 1)
        except OSError as exc:
            raise Blocked("manifest unavailable") from exc
        require(len(raw) == info.st_size and hmac.compare_digest(sha(raw), trusted),
                "manifest integrity")
        try:
            data = json.loads(raw)
            require(canonical(data) == raw, "manifest encoding")
        except (ValueError, RecursionError) as exc:
            raise Blocked("manifest encoding") from exc
        require(isinstance(data, dict) and set(data) == {
                    "identity", "version", "context", "captured_at", "sets"}
                and isinstance(data["captured_at"], str)
                and isinstance(data["identity"], str) and len(data["identity"]) == 32
                and all(c in "0123456789abcdef" for c in data["identity"])
                and isinstance(data["sets"], dict) and set(data["sets"]) == {"R", "S"},
                "manifest schema")
        for entry in data["sets"].values():
            require(isinstance(entry, dict) and set(entry) == {"inventory", "size", "digest"}
                    and isinstance(entry["inventory"], dict)
                    and 0 < len(entry["inventory"]) <= MAX_MEMBERS
                    and type(entry["size"]) is int and entry["size"] > 0
                    and isinstance(entry["digest"], str) and len(entry["digest"]) == 64,
                    "manifest entry")
        return data

    def resume(self, trusted):
        """Bind a fresh disposable session only after verifying both archives."""
        directory = self.volume / "pair"
        with _pair_fd(self.runtime.root, directory) as parent:
            manifest = self._read_manifest(parent, trusted)
        with self._checked(directory, manifest, trusted, resuming=True):
            pass
        self.identity = manifest["identity"]
        return manifest, trusted

    @contextmanager
    def _checked(self, directory, manifest, trusted, *, resuming=False):
        require(hmac.compare_digest(fingerprint(manifest), trusted), "manifest")
        require((resuming or manifest["identity"] == self.identity)
                and manifest["version"] == VERSION, "identity")
        require(set(manifest["sets"]) == {"R", "S"}, "roles")
        self._verify_context(manifest["context"])
        try:
            timestamp = dt.datetime.fromisoformat(manifest["captured_at"])
        except ValueError as exc:
            raise Blocked("capture timestamp") from exc
        require(timestamp.utcoffset() == dt.timedelta(0), "capture timestamp")
        with _pair_fd(self.runtime.root, directory) as parent, ExitStack() as stack:
            require(self._read_manifest(parent, trusted) == manifest, "manifest mismatch")
            for role, box in self._sets():
                entry = manifest["sets"][role]
                stream, info = stack.enter_context(_private_input(parent, role + ".tar", "archive"))
                require(info.st_size == entry["size"] and sha(stream) == entry["digest"],
                        "archive integrity")
                inspect_tar(stream, box.exclusions, budget=entry["size"],
                            links=self._links(role), expected=entry["inventory"])
                if role == "R":
                    runtime = stream
            runtime.seek(0)
            yield runtime

    def verify(self, manifest, trusted):
        with self._checked(self.volume / "pair", manifest, trusted):
            pass

    def restore_runtime(self, manifest, trusted, *, timeout=300):
        """Only R is extracted. S is verified even when restoring R alone."""
        box = self.runtime
        with self._checked(self.volume / "pair", manifest, trusted) as src:
            require(not os.path.lexists(box.stage), "destination exists")
            with tempfile.TemporaryDirectory(dir=box.root) as tmp:
                stage = Path(tmp) / "runtime"
                stage.mkdir(mode=0o700)
                ownership = ["--same-owner"] if os.geteuid() == 0 else []
                try:
                    result = subprocess.run(
                        ["tar", "-xf", "-", "--acls", "--xattrs", "--same-permissions",
                         "--numeric-owner", "--xattrs-include=*", *ownership,
                         "--keep-old-files", "-C", str(stage)], stdin=src,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=timeout)
                except subprocess.TimeoutExpired as exc:
                    raise Blocked("restore timeout") from exc
                require(result.returncode == 0, "extract failed")
                require(inventory(stage) == manifest["sets"]["R"]["inventory"], "restore drift")
                stage.rename(box.stage)
