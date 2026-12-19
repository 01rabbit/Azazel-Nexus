"""Read-only #649 recovery review for trusted synthetic inventories."""
import stat
from pathlib import PurePosixPath

from azazel_r3_backup_review import Blocked, require


def _path(key):
    require(isinstance(key, str) and key and not any(
        c in key for c in ("\0", "\\", "\r", "\n")), "path")
    path = PurePosixPath(key)
    require(not path.is_absolute() and ".." not in path.parts and str(path) == key, "path")
    return path


def _tree(rows, excluded):
    require(isinstance(rows, dict) and "." in rows, "inventory root")
    for key, row in rows.items():
        path = _path(key)
        require(not path.parts or path.parts[0] not in excluded, "excluded")
        require(isinstance(row, dict) and type(row.get("mode")) is int, "entry")
        mode = row["mode"]
        require(stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode), "kind")
        if key == ".":
            require(stat.S_ISDIR(mode), "root type")
        else:
            parent = rows.get(str(path.parent))
            require(isinstance(parent, dict) and type(parent.get("mode")) is int and
                    stat.S_ISDIR(parent["mode"]), "parent")
        if stat.S_ISREG(mode):
            digest = row.get("sha256")
            require(isinstance(digest, str) and len(digest) == 64 and
                    all(c in "0123456789abcdef" for c in digest), "digest")
        if stat.S_ISLNK(mode):
            require(isinstance(row.get("target"), str) and row["target"], "link")


def review_runtime(pair, bundle, live, *, targets, metadata_only=(), post=None,
                   steps_complete=False, wheel_records=(), installer_files=()):
    """Classify facts, never emit commands. All names relative to the R root.

    The caller independently supplies exact §1.2 targets and provenance.
    No pattern expansion. No S path input. The returned categories cannot
    authorize destructive actions. Post must be the actual step 6 snapshot.
    """
    manifest, trusted = bundle
    pair.verify(manifest, trusted)
    original = manifest["sets"]["R"]["inventory"]
    excluded = pair.runtime.exclusions
    require(type(steps_complete) is bool, "step evidence")
    require(post is None or steps_complete, "post without completed install")
    for rows in (original, live, post):
        if rows is not None:
            _tree(rows, excluded)

    def exact(names):
        require(isinstance(names, (list, tuple, set, frozenset)), "target list")
        for key in names:
            path = _path(key)
            require(path.parts and path.parts[0] not in excluded, "target")
        return set(names)

    files, dirs = exact(targets), exact(metadata_only)
    sources = exact(wheel_records) | exact(installer_files)
    require(files.isdisjoint(dirs) and all(
        dirs.isdisjoint(map(str, _path(key).parents)) for key in files), "metadata boundary")
    require(all(key in original and stat.S_ISDIR(original[key]["mode"]) for key in dirs),
            "metadata target")
    result = {key: [] for key in ("restore_file", "metadata_only", "attributed_addition",
                                  "owner_review", "version_conflicts")}
    for key in sorted(original.keys() | live.keys() | (post or {}).keys()):
        old, now, installed = original.get(key), live.get(key), (post or {}).get(key)
        if old == now:
            continue
        if any(part.endswith(".dist-info") for part in _path(key).parts) and old is None:
            result["version_conflicts"].append(key)
        category = "owner_review"
        if post is not None and installed != now:
            # Preserve operator changes after step 6, including removal and chmod.
            result["owner_review"].append(key)
            continue
        if key in dirs and now is not None and stat.S_ISDIR(now["mode"]):
            category = "metadata_only"
        elif key in files and old is not None and stat.S_ISREG(old["mode"]):
            if (now is None or stat.S_ISREG(now["mode"])) and all(
                    str(p) in live and stat.S_ISDIR(live[str(p)]["mode"])
                    for p in _path(key).parents):
                category = "restore_file"
        elif (key in files and old is None and now is not None and installed == now
              and key in sources and stat.S_ISREG(now["mode"])):
            category = "attributed_addition"
        result[category].append(key)
    return result


def state_write_review(pair, bundle, live, *, packaged_policy=None):
    """Flag #649 §1.2 writes inside S without proposing any repair.

    Inputs contain inventory metadata, never the identity proposal payloads.
    Reports intentionally omit proposal names, link targets and digests.
    """
    import re

    manifest, trusted = bundle
    pair.verify(manifest, trusted)
    scope = manifest["context"]["roots"]["S"]
    before = manifest["sets"]["S"]["inventory"]
    for rows in (before, live):
        _tree(rows, pair.state.exclusions)

    findings = []

    def compare(label, path):
        old, now = before.get(path), live.get(path)
        if old == now:
            return
        change = "added" if old is None else "missing" if now is None else "changed"
        findings.append((label, change))

    if scope == "/etc/azazel":
        path = "decoy/edge-redirect-policy.yaml"
        require(isinstance(packaged_policy, str) and len(packaged_policy) == 64 and
                all(c in "0123456789abcdef" for c in packaged_policy), "policy evidence")
        for rows in (before, live):
            row = rows.get(path)
            require(row is not None and stat.S_ISREG(row["mode"]) and
                    row["sha256"] == packaged_policy, "policy drift")
        compare("policy metadata", path)
        compare("profile directory", "mio-profile")
        compare("reviewed signature", "mio-profile/commissioning-proposal.sig")
        for name in sorted(before.keys() | live.keys()):
            if re.fullmatch(r"mio-profile/(?:commissioning-proposal(?:\.expected)?\.json"
                            r"|\.proposal-[0-9a-f]{32})", name):
                compare("legacy proposal", name)
    elif scope == "/var/lib/azazel":
        for suffix in ("", ".tmp"):
            path = "state/install-unmask.json" + suffix
            label = "unmask staging" if suffix else "unmask record"
            compare(label, path)
            if path in live and before.get(path) == live[path]:
                findings.append((label, "present"))
    else:
        raise Blocked("no write review for this scope")
    return findings
