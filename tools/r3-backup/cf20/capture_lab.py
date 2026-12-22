"""Synthetic round trip; only a new runner temporary directory is allowed."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_writer as w
import vault_stream as v


def reject(fn):
    try:
        fn()
    except (OSError, ValueError, subprocess.CalledProcessError):
        return
    raise RuntimeError("accepted negative control")


def gates():
    from types import SimpleNamespace
    from contextlib import ExitStack
    import stat
    source = Path("source").absolute()
    dest = Path("primary").absolute()
    a, b = os.makedev(8, 0), os.makedev(8, 18)
    realstat = Path.lstat
    def attempt(fault):
        sysroot = Path(tempfile.mkdtemp(dir=".")).absolute()
        disk = sysroot/"sda"
        part = disk/"sda1"
        usb = sysroot/("ata" if fault == "bus" else "usb1")/"sdb"
        if fault == "same-parent":
            usb = disk
        for node, number in [(disk, "8:0"), (part, "8:1"), (usb, "8:16")]:
            if node.exists():
                continue
            (node/"holders").mkdir(parents=True)
            (node/"slaves").mkdir()
            (node/"dev").write_text(number)
            (node/"ro").write_text("0" if fault == number else "1")
        (part/"partition").write_text("1")
        out = usb/"sdb2"
        out.mkdir()
        (out/"partition").write_text("1" if fault == "part" else "2")
        if fault == "src-part":
            (disk/"partition").touch()
        for test, node in [("held", disk/"holders"), ("child-held", part/"holders"),
                           ("stack", disk/"slaves"), ("dst-stack", usb/"slaves")]:
            if fault == test:
                (node/"holder").touch()
        mounts = sysroot/"mounts"
        mounts.write_text("1 0 8:1 / /x" if fault == "mounted" else "")
        swaps = sysroot/"swaps"
        swaps.write_text("header\n1" if fault == "swap" else "header\n")
        alias = sysroot/"alias"
        alias.symlink_to(dest, target_is_directory=True)
        def fakepath(path):
            return {"/sys/dev/block/8:0":disk, "/sys/dev/block/8:18":out,
                    "/proc/self/mountinfo":mounts,"/proc/swaps":swaps}.get(str(path), Path(path))
        def info(path):
            if path == source:
                return SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=a)
            if path == dest:
                return SimpleNamespace(st_mode=stat.S_IFDIR | (0o755 if fault == "private" else 0o700),
                                       st_uid=0, st_dev=b)
            return realstat(path)
        def mount(*args):
            opts = [o for o in ("rw","nodev","nosuid","noexec") if o != fault]
            return {"FSTYPE":b"xfs" if fault == "fs" else b"ext4",
                    "FSROOT":b"/other" if fault == "bind" else b"/",
                    "OPTIONS":",".join(opts).encode()}[args[3]]
        with ExitStack() as stack:
            for obj, name, value in [(w,"Path",fakepath),(Path,"lstat",info),
                    (Path,"is_mount",lambda p: fault != "unmounted"),
                    (w,"command",mount),(os,"fstat",lambda fd: SimpleNamespace(st_rdev=a))]:
                stack.enter_context(patch.object(obj,name,value))
            if fault == "non-root":
                stack.enter_context(patch.object(os, "geteuid", return_value=65534))
            engine = stack.enter_context(patch.object(w,"_generation"))
            def call():
                w.capture(source, alias if fault == "symlink" else dest, source_id=a, store_id=b,
                          raw=512 if fault == "length" else 32*w.M,
                          generation="4", key=bytes(32), ceiling=32*w.M, reserve=w.M)
            if fault:
                try:
                    call()
                except ValueError:
                    engine.assert_not_called()
                else:
                    raise AssertionError(fault)
            else:
                call()
                engine.assert_called_once()
    for fault in ("", "bus", "same-parent", "part", "src-part", "8:0", "8:1",
                  "held", "child-held", "stack", "dst-stack", "mounted", "swap",
                  "private", "fs", "bind", "rw", "nodev", "nosuid", "noexec",
                  "unmounted", "length", "symlink", "non-root"):
        attempt(fault)
    print("CAPTURE-GATES-PASS")


def lab():
    raw = 32*w.M
    key = os.urandom(32)
    with open("source", "xb") as out:
        out.write(os.urandom(4*w.M))
        out.seek(raw-512)
        out.write(os.urandom(512))
    dst = Path("primary").absolute()
    dst.mkdir(mode=0o700)
    gates()
    store = dst.stat().st_dev
    reject(lambda: w.capture(Path("source").absolute(), dst, source_id=store,
                            store_id=store, raw=raw, generation="1", key=key,
                            ceiling=raw, reserve=w.M))
    with open("source", "rb", buffering=0) as f:
        def write(gen, cap=raw):
            w._generation(f, dst, store, raw, gen, key, cap, w.M)
        reject(lambda: write("../bad"))
        reject(lambda: write("1", w.M))
        assert not (dst/"pending-1/full.luks").exists()
        with patch.object(w, "_scan", side_effect=["a"*64,"b"*64]):
            reject(lambda: write("2"))
        assert not (dst/"pending-2/unsigned.txt").exists()
        assert all((dst/f"pending-{i}/FAILED").is_file() for i in (1,2))
        write("3")
        reject(lambda: write("3"))
    folder = dst/"pending-3"
    assert (folder/"AWAITING_SIGNATURE").is_file()
    Path("authority").mkdir()
    shutil.copyfile(folder/"unsigned.txt", "authority/doc")
    w.command("openssl","genpkey","-algorithm","ED25519","-out","issuer")
    w.command("openssl","pkey","-in","issuer","-pubout","-out","authority/pub")
    w.command("openssl","pkeyutl","-sign","-rawin","-inkey","issuer",
              "-in","authority/doc","-out","authority/sig")
    pins = [v.file_hash("authority/pub"), v.file_hash("authority/doc")]
    v.verified(*pins, "3", folder/"full.luks")
    with open(folder/"full.luks","rb") as s, open("copy","xb") as d:
        shutil.copyfileobj(s,d)
        d.flush()
        os.fsync(d.fileno())
    dst.rename("unavailable")
    shutil.copyfile("copy","returned")
    reject(lambda: v.verified(*pins, "2", "returned"))
    v.verified(*pins, "3", "returned")
    name = "r3-lab-" + os.urandom(8).hex()
    w.command("cryptsetup","open","--readonly","--key-file","-","returned",name,key=key)
    try:
        subprocess.run([sys.executable,"-IB",v.__file__,"restore",*pins,"3",
                        "returned","/dev/mapper/"+name],check=True)
    finally:
        w.command("cryptsetup","close",name)
    w.command("cmp","source","isolated/verified.raw")
    with open("returned","r+b") as out:
        out.truncate(out.seek(0,2)-1)
    reject(lambda: v.verified(*pins,"3","returned"))
    print("CAPTURE-REPLICA-RESTORE-PASS")


if __name__ == "__main__":
    w.check(os.environ["GITHUB_ACTIONS"] == "true" and
            os.environ["RUNNER_ENVIRONMENT"] == "github-hosted")
    with tempfile.TemporaryDirectory(dir="/mnt") as work:
        os.chdir(work)
        lab()
