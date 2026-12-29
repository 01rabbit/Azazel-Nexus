"""Provision the OS-owned boundary in a trusted, unbooted gateway image.

On a running node only verify pre-existing files and active hold. Never
create live rules, enable a service, restart SSH, or accept a changed file.
"""
import os
from pathlib import Path
import stat
import subprocess
import sys

HERE = Path(__file__).resolve().parent / "review/os-guard"
UNIT = "azazel-os-hold.service"
SYSTEM = Path("etc/systemd/system")
REQUIRE = ("systemd-networkd.service", "systemd-networkd.socket",
           "NetworkManager.service", "networking.service", "ssh.service",
           "azazel-ui.socket", "azazel-ui.service", "azazel-edge-core.service",
           "azazel-edge-gateway.service", "azazel-activated.service")
LINK = SYSTEM / "sysinit.target.wants" / UNIT


def require(ok, reason):
    if not ok:
        raise SystemExit("OS guard refused: " + reason)


def files():
    result = {Path("etc/azazel-os-guard/guard_watch.py"): "guard_watch.py",
              SYSTEM / "nftables.service.d/90-azazel-guard.conf": "nft-owner.conf",
              Path("etc/sysusers.d/azazel-os-hold.conf"): "azazel-os-hold.conf",
              SYSTEM / UNIT: UNIT,
              Path("etc/azazel-os-guard/static.nft"): "static.nft",
              Path("etc/azazel-os-guard/hold.nft"): "hold.nft",
              SYSTEM / "ssh.socket.d/90-azazel-guard.conf": "protected-socket.conf"}
    for unit in REQUIRE:
        result[SYSTEM / (unit + ".d") / "90-azazel-guard.conf"] = "require-hold.conf"
    return result


def verify_parent(root, target, stage):
    part = root
    for component in ("", *target.parent.parts):
        part = part / component
        if stage and not os.path.lexists(part):
            continue
        st = part.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                and not st.st_mode & 0o022, "unsafe parent for " + str(target))
        # The non-root hold service needs search permission inside the image.
        # Never widen pre-existing directories, even after an interrupted mkdir.
        if part in (root / 'etc', root / 'etc/azazel-os-guard'):
            require(st.st_mode & stat.S_IXGRP and st.st_mode & stat.S_IXOTH,
                    'hold service traversal refused: ' + str(part.relative_to(root)))


def verify_live():
    def read(*args):
        return subprocess.check_output(args, timeout=8, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    try:
        active = read("systemctl", "is-active", UNIT).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit("OS guard refused: cannot confirm active hold") from exc
    require(active == b"active", "inactive hold")
    require(read("systemctl", "show", UNIT, "-p", "NeedDaemonReload", "--value").strip()
            == b"no", "stale unit")
    require(read("systemctl", "show", "azazel-edge-enforce.service", "-p", "LoadState",
                 "--value").strip() in (b"masked", b"not-found"), "external enforce")
    require(read("systemctl", "show", "azazel-edge-enforce.service", "-p", "MainPID",
                 "--value").strip() == b"0", "external process")
    # Produce the reference from the reviewed files in a new empty namespace.
    dump = 'for t in static boundary mirror; do nft -s -n list table inet azazel_management_$t || exit 1; done'
    expected = read("unshare", "--net", "sh", "-ec",
                    'nft -f "$1"; nft -f "$2"; ' + dump, "reference",
                    str(HERE / "static.nft"), str(HERE / "hold.nft"))
    require(expected and read("sh", "-ec", dump) == expected, "effective policy drift")
    # Use the reviewed package (not a module from the installed target).
    # Keep the independent inet reference above. Require one complete snapshot too.
    import runpy
    guard = runpy.run_path(str(HERE / "guard_watch.py"))
    roles = guard["configured_roles"]()
    require(guard["role_check"]([], roles) and "protected" in roles.values(), "inventory")
    seen = guard["startup_topology"](roles)
    guard["verify"](roles, timeout=8, full=True)
    guard["startup_topology"](roles, required=seen)
    require(roles == guard["configured_roles"](), "inventory changed")



def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_parent(root, rel):
    parent = root
    for part in rel.parent.parts:
        child = parent / part
        if not os.path.lexists(child):
            child.mkdir(mode=0o755)
            # Trusted offline image, exclusive writer. Fix only our new inode.
            fd = os.open(child, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fchmod(fd, 0o755)
                os.fsync(fd)
            finally:
                os.close(fd)
        sync_dir(parent)
        parent = child
    verify_parent(root, rel, False)


def publish(src, dst):
    # Same directory, exclusive publication. Never replace an existing object.
    import ctypes as c
    libc = c.CDLL(None, use_errno=True)
    if sys.platform == 'linux':
        result = libc.renameat2(-100, os.fsencode(src), -100, os.fsencode(dst), 1)
    elif sys.platform == 'darwin':
        result = libc.renamex_np(os.fsencode(src), os.fsencode(dst), 4)
    else:
        raise SystemExit('no exclusive rename')
    if result != 0:
        error = c.get_errno()
        raise OSError(error, os.strerror(error))


def stage_file(dest, data):
    import tempfile
    # Offline, exclusive writer only. Never reuse or load an interrupted temp.
    # No unit or .conf suffix; retain interrupted files for inspection.
    if not os.path.lexists(dest):
        fd, name = tempfile.mkstemp(prefix='.az-stage-', dir=dest.parent)
        with os.fdopen(fd, 'wb') as out:
            require(out.write(data) == len(data), 'short write')
            out.flush()
            os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
        publish(name, dest)
    sync_dir(dest.parent)
    st = dest.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == 0o644 and dest.read_bytes() == data, 'stage drift')


def main():
    require(len(sys.argv) == 2, "expected image root or --verify-live")
    stage = sys.argv[1] != "--verify-live"
    root = Path(sys.argv[1]) if stage else Path("/")
    require(root.is_absolute() and root.resolve(strict=True) == root and
            (not stage or not root.samefile("/")), "invalid image root")
    targets = files()
    for rel in [*targets, LINK]:
        verify_parent(root, rel, stage)
        dest = root / rel
        if not os.path.lexists(dest):
            require(stage, "incomplete image")
            continue
        if rel == LINK:
            require(dest.is_symlink() and os.readlink(dest) == "../" + UNIT, "activation link")
            continue
        st = dest.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
                and stat.S_IMODE(st.st_mode) == 0o644
                and dest.read_bytes() == (HERE / targets[rel]).read_bytes(), "installed drift")
    if not stage:
        verify_live()
        return
    for rel, source in targets.items():
        dest = root / rel
        ensure_parent(root, rel)
        stage_file(dest, (HERE / source).read_bytes())
    link = root / LINK
    ensure_parent(root, LINK)
    if not os.path.lexists(link):
        link.symlink_to("../" + UNIT)
    sync_dir(link.parent)
    require(link.is_symlink() and os.readlink(link) == "../" + UNIT, 'activation link')


if __name__ == "__main__":
    main()
