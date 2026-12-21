"""Disposable guest image only. Never accepts a live target or external media."""
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checks
import hashlib
import shutil

SAMPLE = b'{"guest0":"protected"}\n'
PIN = hashlib.sha256(SAMPLE).hexdigest()
TOOL = Path("packaging/os_guard_image.py").resolve()
spec = importlib.util.spec_from_file_location("image", TOOL)
image = importlib.util.module_from_spec(spec)
spec.loader.exec_module(image)
ENFORCE = image.SYSTEM / "azazel-edge-enforce.service"
LEGACY = Path("usr/lib/systemd/system") / ENFORCE.name
APPROVED = {p: (image.HERE / src).read_bytes() for p, src in image.files().items()}
LINK = image.LINK
ORDER = [*APPROVED, LINK]


def check(value, reason):
    if not value:
        raise RuntimeError(reason)


def complete(root):
    checks.overrides(root, image.REQUIRE, APPROVED)
    count = 0
    for rel in ORDER:
        image.verify_parent(root, rel, True)
        f = root / rel
        if not os.path.lexists(f):
            continue
        count += 1
        s = f.lstat()
        check(s.st_uid == s.st_gid == 0 and s.st_nlink == 1, "owner or links")
        if rel == LINK:
            check(f.is_symlink() and os.readlink(f) == "../" + image.UNIT, "activation")
        else:
            check(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o644
                  and f.read_bytes() == APPROVED[rel], "drift")
    check(count in (0, 18), "partial")
    return count == 18


def run(root, ok=True):
    result = subprocess.run([sys.executable, "-IB", TOOL, root], capture_output=True)
    check((result.returncode == 0) == ok, "installer verdict")


def reject(root):
    try:
        complete(root)
    except (RuntimeError, SystemExit, ValueError):
        return
    raise AssertionError("unrecognized partial or conflicting image")


def install_checked(root):
    complete(root)
    checks.roles(root, PIN, ["guest0"])
    run(root)
    check(complete(root), "incomplete stage")


def inhibit_local(root):
    # Rehearsal only. Keep exact bytes outside all unit search paths.
    p = root / ENFORCE
    s = p.lstat()
    check(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == 0, "local unit")
    saved = root / "private-fixture"
    saved.mkdir(mode=0o700)
    def record(item):
        st = item.lstat()
        return (hashlib.sha256(item.read_bytes()).digest(), st.st_mode, st.st_uid, st.st_gid,
                {name: os.getxattr(item, name) for name in os.listxattr(item)})
    before = record(p)
    p.rename(saved / p.name)
    check(record(saved / p.name) == before, "quarantine drift")
    p.symlink_to("/dev/null")


def offline_tests():
    check(len(ORDER) == 18, "changed contract")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        check(not complete(root), "baseline")
        role = root / checks.ROLES
        role.parent.mkdir(parents=True)
        for value in (None, b'{"guest0":"wan"}', b'{"guest0":"protected","guest0":"wan"}'):
            if value:
                role.write_bytes(value)
            try:
                install_checked(root)
            except (ValueError, FileNotFoundError):
                pass
            else:
                raise AssertionError("roles")
            check(not complete(root), "premature staging")
        role.write_bytes(SAMPLE)
        role.chmod(0o644)
        for unit in (image.UNIT, "ssh.socket", "ssh.service", "nftables.service"):
            for tree in checks.TREES:
                f = root / tree / (unit + ".d/99-local.conf")
                f.parent.mkdir(exist_ok=True, parents=True)
                f.write_text("[Unit]\nAfter=\n")
                reject(root)
                f.unlink()
        for key in ("sshd.service.d/99-local.conf", "ssh.socket", "nftables.service"):
            f = root / image.SYSTEM / key
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("[Unit]\\nAfter=\\n")
            reject(root)
            f.unlink()
        print("PASS alias and unit overrides D5-D7")
        install_checked(root)
        check(complete(root), "install")
        for unit in (image.UNIT, "ssh.socket", "ssh.service", "nftables.service"):
            f = root / image.SYSTEM / (unit + ".d/99-local.conf")
            f.write_text("[Unit]\nAfter=\n")
            reject(root)
            f.unlink()
        local = root / ENFORCE
        local.write_text("legacy")
        reject(root)
        inhibit_local(root)
        check(os.readlink(local) == "/dev/null" and
              (root / "private-fixture" / local.name).read_text() == "legacy", "legacy")
        print("PASS unapproved overrides, missing and wrong roles, local enforce")
        for rel in ORDER:
            f = root / rel
            original = f.with_name(f.name + ".saved")
            f.rename(original)
            reject(root)
            if rel == LINK:
                f.symlink_to("/dev/null")
            else:
                f.write_bytes(b"conflicting local edit")
            reject(root)
            run(root, False)
            check(f.is_symlink() if rel == LINK else f.read_bytes() == b"conflicting local edit",
                  "overwrote local edit")
            f.unlink()
            original.rename(f)
        item = root / ORDER[0]
        item.chmod(0o666)
        run(root, False)
        reject(root)
        item.chmod(0o644)
        (root / "duplicate").hardlink_to(item)
        run(root, False)
        reject(root)
        (root / "duplicate").unlink()
        check(complete(root), "final")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "shadow").mkdir()
        (root / "etc").symlink_to("shadow")
        run(root, False)
        reject(root)
        check(not list((root / "shadow").iterdir()), "ancestor")
    print("PASS 18 missing + 18 conflicts, mode, hardlink, parent symlink")


def stage_guest(root):
    check(root.is_absolute() and root.resolve(strict=True) == root and root.name == "root"
          and root.parent.name.startswith("guard.") and not root.samefile("/")
          and (root / "opt/probe.sh").is_file(), "not disposable fixture")
    check(not complete(root), "expected legacy baseline")
    for rel in (LEGACY, ENFORCE):
        image.verify_parent(root, rel, True)
        check(not os.path.lexists(root / rel), "unplanned existing unit")
    # Synthetic enabled legacy service; its persistent mask must win at boot.
    legacy = root / LEGACY
    legacy.write_text("[Unit]\nDescription=Legacy fixture\n[Service]\nType=oneshot\n"
                      "ExecStart=/usr/bin/touch /run/legacy-started\n")
    (root / ENFORCE).symlink_to("/dev/null")
    wants = root / image.SYSTEM / "guard-test.target.wants"
    wants.mkdir(exist_ok=True)
    (wants / ENFORCE.name).symlink_to("/" + str(LEGACY))
    proof = root / "opt/probe.sh"
    original = proof.read_text()
    snippet = """dump_hold() {
    rc=$?
    trap - EXIT TERM
    if [ "$rc" -ne 0 ]; then
        journalctl -b --no-pager -u azazel-os-hold.service -o short-monotonic >/dev/ttyS0 || true
        echo GUARD-FAILURE-DIAGNOSTICS
        journalctl -b --no-pager -u azazel-os-hold.service -u guard-bridge.service -o short-monotonic || true
        systemctl show azazel-os-hold.service -p Result -p ExecMainStatus -p ActiveState || true
    fi
    systemctl --no-block poweroff
    exit "$rc"
}
trap dump_hold EXIT
trap 'exit 143' TERM
test "$(systemctl show azazel-edge-enforce.service -p LoadState --value)" = masked
test "$(systemctl show azazel-edge-enforce.service -p MainPID --value)" = 0
test ! -e /run/legacy-started
echo LEGACY-ENFORCER-HELD
"""
    proof.write_text(original.replace("stamp() {", snippet + "stamp() {", 1))
    roles = root / checks.ROLES
    roles.parent.mkdir(exist_ok=True)
    with roles.open("xb") as f:
        f.write(SAMPLE)
    roles.chmod(0o644)
    install_checked(root)
    shutil.copyfile(Path(__file__).with_name("checks.py"), root / "opt/checks.py")
    ssh = root / "opt/ssh-test.sh"
    ssh.write_text(ssh.read_text().replace("ip link set guest0 up",
        "ip link set guest0 up\npython3 -IB /opt/checks.py members " + PIN))
    proof.write_text(proof.read_text().replace("    /bin/sh /opt/ssh-test.sh",
        "    python3 -IB /opt/checks.py live\n    /bin/sh /opt/ssh-test.sh"))
    check(complete(root), "incomplete")
    before = [(root / rel).lstat().st_ino for rel in ORDER]
    run(root)
    check(complete(root) and before == [(root / rel).lstat().st_ino for rel in ORDER],
          "idempotence")
    print("PASS staged offline and rechecked 18 targets")


if __name__ == "__main__":
    check(os.geteuid() == 0 and os.environ.get("GUARD_SYNTHETIC") == "1", "fixture only")
    if len(sys.argv) == 1:
        offline_tests()
    else:
        stage_guest(Path(sys.argv[1]))
