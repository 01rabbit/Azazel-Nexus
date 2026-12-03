#!/usr/bin/env python3
"""Provision the fixed Mission Pack reader without creating unencrypted state."""
from __future__ import annotations

import argparse
import grp
import json
import os
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from azazel_nexus.hil_preflight import luks_backed


def migrate_operator_trust(root: Path, gid: int | None, *, accounts: bool = True,
                           owner: int = 0) -> bool:
    """Give an EXISTING operator trust store to the reader group; never create it.

    The store holds operator public keys and revocations only. Its readers
    hold the supplementary group azmission-read (azazel-mio-locald did, until
    ADR-0016), so the directory becomes root:azmission-read 0750 and operators.json 0640. Every
    descriptor is checked before anything changes; any unsafe object refuses the
    whole migration. ``owner`` is a test seam for unprivileged temp trees.
    """
    directory = root / "etc/azazel/operator-trust"
    if not directory.exists() and not directory.is_symlink():
        return False
    refused = ("refusing to migrate operator trust store "
               "(requires root-owned, non-symlink, single-link, non-writable objects): ")
    descriptors = []
    try:
        try:
            dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                             | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as exc:
            raise ValueError(refused + str(directory)) from exc
        descriptors.append((dir_fd, 0o750, directory))
        try:
            file_fd = os.open("operators.json", os.O_RDONLY | os.O_NOFOLLOW
                              | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
        except FileNotFoundError:
            file_fd = None
        except OSError as exc:
            raise ValueError(refused + str(directory / "operators.json")) from exc
        if file_fd is not None:
            descriptors.append((file_fd, 0o640, directory / "operators.json"))
        for fd, _, path in descriptors:
            info = os.fstat(fd)
            is_dir = fd == dir_fd
            kind = stat.S_ISDIR if is_dir else stat.S_ISREG
            if (not kind(info.st_mode) or info.st_mode & 0o022
                    or accounts and info.st_uid != owner
                    or not is_dir and info.st_nlink != 1):
                raise ValueError(refused + str(path))
            if gid is not None and info.st_gid not in (0, gid):
                raise ValueError(f"refusing to replace operator trust group: {path}")
        for fd, mode, _ in descriptors:
            if gid is not None:
                os.fchown(fd, -1, gid)
            os.fchmod(fd, mode)
    finally:
        for fd, _, _ in descriptors:
            os.close(fd)
    return True


def provision(root: Path, *, accounts: bool = True, staging: bool = False,
              encrypted=luks_backed) -> None:
    gid = grp.getgrnam("azmission-read").gr_gid if accounts else None

    def checked(path: Path, directory: bool) -> None:
        info = path.lstat()
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        if (not kind(info.st_mode) or info.st_mode & 0o022
                or accounts and info.st_uid != 0):
            raise ValueError("Mission Pack reader requires root-owned non-writable installation paths")

    def chmod(path: Path, mode: int) -> None:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            os.fchmod(fd, mode)
        finally:
            os.close(fd)

    def access(path: Path, directory: bool, *, exact: bool = False) -> None:
        checked(path, directory)
        info = path.lstat()
        # Keep world-traversable parents and their existing groups untouched.
        if directory and not exact and info.st_mode & 0o001:
            return
        if directory and gid is not None and info.st_gid not in (0, gid):
            raise ValueError(f"refusing to replace private directory group: {path}")
        if gid is not None:
            os.chown(path, -1, gid, follow_symlinks=False)
        mode = (0o2750 if directory else 0o640) if exact else (
            stat.S_IMODE(info.st_mode) | (0o010 if directory else 0o040))
        chmod(path, mode)

    def parents(path: Path, *, create: bool = False) -> None:
        for parent in reversed(path.parents):
            if parent == root or root not in parent.parents:
                continue
            if create:
                parent.mkdir(mode=0o711, exist_ok=True)
            access(parent, True)

    store = root / "data/azazel/mission-packs"
    existing = store
    while not existing.exists():
        existing = existing.parent
    if staging or encrypted(existing):
        parents(store, create=True)
        for directory in (store, store / "generations"):
            directory.mkdir(mode=0o2750, exist_ok=True)
            access(directory, True, exact=True)
        # The only reader-visible root file is current. Audit and interrupted
        # writer state (including pointer temporaries) stay owner-only.
        for path in store.iterdir():
            if path.name == "current" or path.is_dir():
                continue
            checked(path, False)
            if accounts:
                os.chown(path, 0, -1, follow_symlinks=False)
            chmod(path, 0o600)
        # Upgrade retained published selections, never hidden interrupted stages
        # or the writer's audit/lock files. Symlinks and unsafe writers refuse.
        for generation in (store / "generations").iterdir():
            if not generation.name.isdigit():
                continue
            access(generation, True, exact=True)
            for path in generation.rglob("*"):
                access(path, path.is_dir(), exact=True)
        if (store / "current").exists() or (store / "current").is_symlink():
            access(store / "current", False, exact=True)
    else:
        print("MISSION PACK STORE NOT PROVISIONED: mount commissioned LUKS storage and rerun installer.")

    assets_root = root / "var/lib/azazel/playbooks"
    parents(assets_root, create=True)
    assets_root.mkdir(mode=0o2750, exist_ok=True)
    access(assets_root, True, exact=True)

    trust = root / "etc/azazel/operator-trust"
    if trust.exists() or trust.is_symlink():
        parents(trust)  # Same ancestor checks as config; absent store untouched.
        migrate_operator_trust(root, gid, accounts=accounts)

    config = root / "etc/azazel/mission-pack.json"
    if not config.exists() and not config.is_symlink():
        return  # The installer does not invent commissioned trust/inventory.
    parents(config)
    checked(config, False)
    doc = json.loads(config.read_bytes())
    if doc["schema"] != "azazel-nexus/mission-pack-config/1":
        raise ValueError("unknown commissioned Mission Pack config")
    for asset in doc["assets"]:
        if asset["kind"] != "reasoning_playbook":
            continue
        absolute = Path(asset["path"])
        if (not absolute.is_absolute() or ".." in absolute.parts
                or not absolute.is_relative_to("/var/lib/azazel/playbooks")):
            raise ValueError("playbook must live under /var/lib/azazel/playbooks")
        path = root / absolute.relative_to("/")
        parents(path)
        access(path, False)
    access(config, False, exact=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--without-accounts", action="store_true")
    args = parser.parse_args()
    destination = os.environ.get("DESTDIR")
    root = Path(destination or "/").resolve()
    provision(root, accounts=not args.without_accounts, staging=root != Path("/"))


if __name__ == "__main__":
    main()
