"""Disposable guest image only. Never accepts a live target or external media."""
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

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
    except (RuntimeError, SystemExit):
        return
    raise AssertionError("unrecognized partial or conflicting image")


def offline_tests():
    check(len(ORDER) == 18, "changed contract")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        check(not complete(root), "baseline")
        run(root)
        check(complete(root), "install")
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
    checks = """test "$(systemctl show azazel-edge-enforce.service -p LoadState --value)" = masked
test "$(systemctl show azazel-edge-enforce.service -p MainPID --value)" = 0
test ! -e /run/legacy-started
echo LEGACY-ENFORCER-HELD
"""
    proof.write_text(original.replace("stamp() {", checks + "stamp() {", 1))
    run(root)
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
