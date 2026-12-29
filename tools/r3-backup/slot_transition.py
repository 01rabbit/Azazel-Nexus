"""Rehearse a forward-only Edge slot switch in a private, unbooted image copy."""
import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import re
import stat

from azazel_nexus import edge_issuer, edge_package
from azazel_r3_backup_review import Blocked, canonical, fingerprint, inventory, require
from cprime_review import NEW, OLD
from tools.check_gateway_handoff import MANIFEST as NEW_MANIFEST
from migration_policy import LEGACY, WEB, read_policy

VERSIONS = ("0.2.3", "0.2.4")
ARCHIVES = (OLD, NEW)
SLOT = Path("opt/azazel/edge-core")
NEXT = SLOT.with_name(".edge-core-0.2.4-staged")
PREVIOUS = SLOT.with_name(".edge-core-0.2.3-retained")
POLICY = Path("etc/azazel/decoy/edge-redirect-policy.yaml")
POLICY_STAGE = POLICY.with_name(".edge-redirect-policy-exchange")
SLOTS = (SLOT, NEXT, PREVIOUS)
POLICIES = (POLICY, POLICY_STAGE)
# Each row describes the *entire* observed layout, including required absences.
LAYOUTS = (
    (("old", "new", None), ("old", "new")),
    ((None, "new", "old"), ("old", "new")),
    ((None, "new", "old"), ("new", "old")),
    (("new", None, "old"), ("new", "old")),
)
FLOOR = Path("var/lib/azazel/state/edge-issuer/floor.json")
JOURNAL = SLOT.parent / ".edge-slot-journal"
UNITS = ("azazel-edge-core", "azazel-edge-gateway", "azazel-edge-gateway-source")
PACKAGING = Path(__file__).resolve().parents[2] / "packaging"
ADMIN = Path("etc/systemd/system")
VENDOR = Path("usr/lib/systemd/system")
# Linux system manager lookup order on the reviewed Debian 13 image.
UNIT_PATHS = ("etc/systemd/system.control", "run/systemd/system.control", "run/systemd/transient",
              "run/systemd/generator.early", str(ADMIN), "etc/systemd/system.attached",
              "run/systemd/system", "run/systemd/system.attached", "run/systemd/generator",
              "usr/local/lib/systemd/system", str(VENDOR), "run/systemd/generator.late")
BOOT_GATE = f"[Unit]\nAssertPathExists=/{JOURNAL}/slot-promoted\n".encode()
STEPS = ("prepared", "slot-withdrawn", "policy-exchanged", "slot-promoted")
DIR_FLAGS = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def identify_slot(path, references):
    rows = inventory(path, byte_limit=2 << 30)
    digest = fingerprint(rows)
    require(digest in references, "slot differs from independently reviewed inventory")
    index = references.index(digest)
    version = VERSIONS[index]
    stem = "azazel-edge-core-" + version + "-x86_64"
    archive, manifest = stem + ".tar.gz", stem + ".manifest.json"
    expected = {".", "bin", "config", *edge_package.BOUND_COMPONENTS, archive, manifest, manifest + ".sig"}
    require(set(rows) == expected, "unexpected installed file set")
    for name, row in rows.items():
        mode = row["mode"]
        is_dir = name in (".", "bin", "config")
        require((stat.S_ISDIR(mode) if is_dir else stat.S_ISREG(mode))
                and row["uid"] == 0 and not mode & 0o7022, "unsafe installed entry")
    require(rows["bin/azazel-edge-core"]["mode"] & 0o111, "non-executable component")
    require("sha256:" + rows[archive]["sha256"] == ARCHIVES[index], "wrong pinned archive")
    require((path / manifest).stat().st_size <= 1 << 20
            and (path / (manifest + ".sig")).stat().st_size == 64, "manifest or signature size")
    doc = json.loads((path / manifest).read_bytes())
    require(isinstance(doc, dict) and doc.get("version") == version
            and doc.get("contract") == "azazel-edge-core/package-manifest/v2"
            and doc.get("package") == "azazel-edge-core" and doc.get("artifact") == archive
            and doc.get("architecture") == "x86_64" and doc.get("digest") == ARCHIVES[index]
            and doc.get("capabilities") == [edge_package.GATEWAY_OBSERVATION_CAPABILITY],
            "gateway manifest mismatch")
    extracted = {name: "sha256:" + rows[name]["sha256"] for name in edge_package.BOUND_COMPONENTS}
    require(edge_package._manifest_components(doc) == extracted
            == edge_package._archive_components((path / archive).read_bytes()), "component mismatch")
    if index == 1:
        require(rows[manifest]["sha256"] == NEW_MANIFEST, "unreviewed replacement manifest")
        require(rows["config/redirect_policy.yaml"]["sha256"] == WEB, "embedded policy mismatch")
    return ("old", "new")[index]


def observed(image, refs):
    slots = tuple(identify_slot(image / p, refs) if os.path.lexists(image / p) else None for p in SLOTS)
    policies = []
    for rel in POLICIES:
        path = image / rel
        try:
            read_policy(path, 0, 0, 0o644, LEGACY)
            policies.append("old")
        except Blocked:
            read_policy(path, 0, 0, 0o644, WEB)
            policies.append("new")
    layout = slots, tuple(policies)
    require(layout in LAYOUTS, "unknown slot/policy combination")
    return LAYOUTS.index(layout)


def rename(source, dest, *, exchange):
    # Both names share a parent. Never overwrite a retained slot; the one
    # exchange keeps the exact old policy inode as evidence.
    libc = ctypes.CDLL(None, use_errno=True)
    flags = 2 if exchange else 1  # RENAME_EXCHANGE / RENAME_NOREPLACE
    if libc.renameat2(-100, os.fsencode(source), -100, os.fsencode(dest), flags):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def publish(journal, name, data, cut, *, mode=0o600):
    directory = os.open(journal, DIR_FLAGS)
    try:
        fd = os.open(".", os.O_RDWR | os.O_TMPFILE, 0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(fd, mode)
            stream.write(data)
            stream.flush()
            os.fsync(fd)
            cut(name + ":record-synced")
            os.link(f"/proc/self/fd/{fd}", name, dst_dir_fd=directory)
            cut(name + ":record-linked")
            os.fsync(directory)
            cut(name + ":record-durable")
    finally:
        os.close(directory)


def sync_inputs(image):
    # Persist the initial trees and their names before committing any intent.
    def fail(exc):
        raise exc

    for rel in (SLOT, NEXT):
        for folder, _, files in os.walk(image / rel, topdown=False, onerror=fail):
            for name in files:
                sync(Path(folder) / name)
            sync(Path(folder))
    for rel in POLICIES:
        sync(image / rel)
    for parent in (SLOT.parent, POLICY.parent):
        for rel in (parent, *parent.parents):
            sync(image / rel)


def matches_file(path, data):
    st = path.lstat()
    return (stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
            and not st.st_mode & 0o022 and st.st_size == len(data)
            and not os.listxattr(path) and path.read_bytes() == data)


def check_units(image):
    """Refuse alternate fragments and drop-ins that could reset the start assertion."""
    for lookup in UNIT_PATHS:
        directory = image
        for part in Path(lookup).parts:
            directory /= part
            if not os.path.lexists(directory):
                break
            st = directory.lstat()
            require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                    "unsafe system unit lookup path")
        else:
            for prefix in ("service.d", "azazel-.service.d", "azazel-edge-.service.d",
                           "azazel-edge-gateway-.service.d"):
                require(not os.path.lexists(directory / prefix), "unreviewed inherited drop-in")
            for unit in UNITS:
                name = unit + ".service"
                fragment = directory / name
                if lookup == str(VENDOR):
                    require(matches_file(fragment, (PACKAGING / "systemd" / name).read_bytes()),
                            "unreviewed service fragment")
                elif os.path.lexists(fragment):
                    require(fragment.is_symlink() and os.readlink(fragment) == "/dev/null",
                            "overriding service fragment")
                drop = directory / (name + ".d")
                if not os.path.lexists(drop):
                    continue
                st = drop.lstat()
                require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                        "unsafe service drop-in")
                for entry in drop.iterdir():
                    if lookup == str(ADMIN) and entry.name == "91-edge-slot.conf":
                        continue  # Strict bytes and mode are checked before mutation.
                    require(lookup == str(ADMIN) and entry.name == "90-azazel-guard.conf"
                            and matches_file(entry, (PACKAGING / "review/os-guard/require-hold.conf").read_bytes()),
                            "unreviewed service drop-in")
    require((image / VENDOR).is_dir(), "missing vendor units")


def transition(lab, references, *, check_only=False, cut=lambda _: None):
    require(len(references) == 3 and references[0] != references[1]
            and all(re.fullmatch("[0-9a-f]{64}", ref) for ref in references),
            "trusted old/new inventories and old floor digest required")
    refs, floor_digest = references[:2], references[2]
    require(lab.is_absolute() and lab.resolve(strict=True) == lab and lab != Path("/"), "private lab")
    image = lab / "image"
    journal = image / JOURNAL
    parents = {lab, image, journal}
    for parent in (SLOT.parent, POLICY.parent, FLOOR.parent, ADMIN):
        parents.update(image / rel for rel in (parent, *parent.parents))
    for path in parents:
        st = path.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
                and not os.listxattr(path) and st.st_dev == lab.stat().st_dev, "unsafe image directory")
    require(all(stat.S_IMODE(p.stat().st_mode) == 0o700 for p in (lab, journal)), "private workspace")
    # Disallow nested mounts, including a bind mount with the same st_dev.
    mounts = Path("/proc/self/mountinfo").read_bytes().splitlines()
    for line in mounts:
        mount = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), line.split()[4])
        require(not Path(os.fsdecode(mount)).is_relative_to(lab), "mounted rehearsal subtree")
    lock = os.open(journal, DIR_FLAGS)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_units(image)
        floor = edge_issuer.decode_floor(read_policy(image / FLOOR, 0, 0, 0o644, floor_digest))
        require((floor.version, floor.package_digest) == (VERSIONS[0], ARCHIVES[0]), "unexpected trust floor")
        entries = {path.name for path in journal.iterdir()}
        count = len(entries)
        require(count <= len(STEPS), "unexpected journal entry")
        transaction = dict(contract="edge-slot-rehearsal/v1", old=refs[0], new=refs[1],
                           floor=floor_digest, archive_pins=ARCHIVES, policy_pins=(LEGACY, WEB))
        records = [canonical({**transaction, "step": name}) + b"\n" for name in STEPS]
        require(entries == set(STEPS[:count]), "journal gap or unknown entry")
        for name, data in zip(STEPS[:count], records):
            path = journal / name
            st = path.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                    and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size == len(data)
                    and not os.listxattr(path) and path.read_bytes() == data, "journal mismatch")
        state = observed(image, refs)
        allowed = (count - 1, count) if count else (0,)
        require(state in allowed, "journal/layout mismatch")
        gates = [image / ADMIN / f"{unit}.service.d" / "91-edge-slot.conf" for unit in UNITS]
        # Review every existing destination before making a single change.
        for gate in gates:
            if os.path.lexists(gate.parent):
                st = gate.parent.lstat()
                require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
                        and not os.listxattr(gate.parent), "unsafe unit drop-in directory")
            if os.path.lexists(gate):
                st = gate.lstat()
                require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                        and stat.S_IMODE(st.st_mode) == 0o644 and not os.listxattr(gate)
                        and st.st_size == len(BOOT_GATE) and gate.read_bytes() == BOOT_GATE,
                        "unexpected unit drop-in")
            else:
                require(count == 0, "missing boot inhibit")
        if check_only:
            return count == len(STEPS) and state == len(STEPS) - 1
        # Even if a name is visible after restart, its directory sync may
        # have been interrupted. Repeat that barrier before moving on.
        sync(journal)
        sync(lab)
        if count == 0:
            for gate in gates:
                if not gate.parent.exists():
                    gate.parent.mkdir(mode=0o755)
                    cut(gate.parent.name + ":created")
                sync(gate.parent.parent)
                if not gate.exists():
                    publish(gate.parent, gate.name, BOOT_GATE,
                            lambda event: cut(gate.parent.name + ":" + event), mode=0o644)
                sync(gate.parent)
            sync(image / ADMIN.parent)
            sync_inputs(image)
            publish(journal, STEPS[0], records[0], cut)
            count = 1
        moves = ((SLOT, PREVIOUS), (POLICY, POLICY_STAGE), (NEXT, SLOT))
        for step in range(count, len(STEPS)):
            src, dst = moves[step - 1]
            if state == step - 1:
                rename(image / src, image / dst, exchange=step == 2)
                cut(STEPS[step] + ":renamed")
            sync((image / src).parent)
            cut(STEPS[step] + ":names-durable")
            state = observed(image, refs)
            require(state == step, "unexpected post-switch layout")
            publish(journal, STEPS[step], records[step], cut)
        return True
    finally:
        os.close(lock)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", type=Path)
    parser.add_argument("old_inventory_sha256")
    parser.add_argument("new_inventory_sha256")
    parser.add_argument("old_floor_sha256")
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    try:
        ready = transition(args.lab, (args.old_inventory_sha256, args.new_inventory_sha256, args.old_floor_sha256),
                           check_only=args.check_only)
    except (OSError, ValueError, edge_issuer.IssuerRefused, edge_package.EdgePackageRefused) as exc:
        parser.exit(2, f"Slot migration held: {exc}\n")
    raise SystemExit(0 if ready else 1)
