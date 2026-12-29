"""Prepare an offline policy candidate from independently verified inventory evidence.

This step has no installed-root argument. The caller supplies the policy captured
in R3 and the previously authenticated Edge floor. Only a private staging directory
is writable. The published file itself is the durable policy-prepared checkpoint.
"""
import argparse
import hashlib
import os
from pathlib import Path
import stat

from azazel_nexus.edge_issuer import decode_floor
from azazel_r3_backup_review import require
from cprime_review import OLD

# Nexus revision 8da8568d, before the web-only policy change in 079f53f9.
LEGACY = "d504caa338b00ff4523bcd6998d9daca86394ac0355b4ce35c78f819a102a1db"
WEB = "bb5e36803633f6d5690d0d2e650c0bdf3ce48a5ba55205b811909cf591759781"
SOURCE = Path(__file__).resolve().parents[2] / "packaging/decoy/edge-redirect-policy.yaml"
OUTPUT = "edge-0.2.4-web-policy.prepared"


def read_policy(path, uid, gid, mode, digest, *, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, mode)
                and not os.listxattr(fd), "unrecognized policy attributes")
        data = stream.read(65537)
        require(len(data) <= 65536 and hashlib.sha256(data).hexdigest() == digest,
                "unrecognized policy bytes")
        return data


def prepare(directory, captured_policy, floor_bytes):
    floor = decode_floor(floor_bytes)
    require((floor.version, floor.package_digest) == ("0.2.3", OLD), "unexpected Edge floor")
    require(directory.is_absolute() and directory.resolve(strict=True) == directory,
            "indirect staging directory")
    require(captured_policy.absolute() == captured_policy.resolve(strict=True),
            "indirect legacy policy")
    read_policy(captured_policy, 0, 0, 0o644, LEGACY)
    web = SOURCE.read_bytes()
    require(hashlib.sha256(web).hexdigest() == WEB, "packaged policy drift")
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700
                and not os.listxattr(fd), "private staging directory required")
        try:
            os.stat(OUTPUT, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            # Linux linkat publishes only a complete, synced inode. A crash
            # before the link leaves no partial file or recovery scratch name.
            stage = os.open(".", os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=fd)
            with os.fdopen(stage, "wb") as work:
                os.fchmod(stage, 0o600)
                work.write(web)
                work.flush()
                os.fsync(stage)
                try:
                    os.link(f"/proc/self/fd/{stage}", OUTPUT, dst_dir_fd=fd)
                except FileExistsError:
                    pass
        read_policy(OUTPUT, st.st_uid, os.getegid(), 0o600, WEB, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("private_stage", type=Path)
    parser.add_argument("captured_policy", type=Path)
    parser.add_argument("authenticated_floor_copy", type=Path)
    args = parser.parse_args()
    source = args.authenticated_floor_copy
    require(source.absolute() == source.resolve(strict=True), "indirect floor copy")
    with os.fdopen(os.open(source, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), "rb") as floor:
        require(stat.S_ISREG(os.fstat(floor.fileno()).st_mode), "invalid floor copy")
        data = floor.read(65537)
        require(len(data) <= 65536, "oversized floor copy")
    prepare(args.private_stage, args.captured_policy, data)
