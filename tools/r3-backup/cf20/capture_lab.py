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


def lab():
    raw = 32*w.M
    key = os.urandom(32)
    with open("source", "xb") as out:
        out.write(os.urandom(4*w.M))
        out.seek(raw-512)
        out.write(os.urandom(512))
    dst = Path("primary").absolute()
    dst.mkdir(mode=0o700)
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
