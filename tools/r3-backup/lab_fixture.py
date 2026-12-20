import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import transfer as t

base = Path.cwd()
src, vol, dest = [base / n for n in ("source", "volume", "stage")]
sock = "var/lib/azazel/run/sample.sock"
link = "opt/sample/python"
plan = {"R": (["etc/azazel", "opt/sample", t.EDGE, "etc/azazel-os-guard", "etc/sysusers.d/azazel-os-hold.conf"], {link: "/usr/bin/python3"}, []),
        "S": (["var/lib/azazel"], {}, [sock]), "offline": (["delivery"], {}, [])}
mode = sys.argv[1]


def refuse(fn, reason):
    try:
        fn()
    except ValueError as error:
        if str(error) != reason:
            raise
        print("refused", reason)
    else:
        raise RuntimeError("unexpected acceptance")


if mode == "seed":
    for item in t.REQUIRED_R:
        p = src / item
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"synthetic")
    for d in ["opt/sample", "var/lib/azazel/run", "delivery", *t.CUT]:
        (src / d).mkdir(parents=True, exist_ok=True)
    for n in t.CUT:
        (src / n / "excluded").write_text("protected fixture")
    (src / link).symlink_to("/usr/bin/python3")
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(str(src / sock))
    (src / "var/lib/azazel/history").write_text("never restore")
    (src / "etc/azazel/test").write_text("private fixture")
    f = src / "opt/sample/config"
    f.write_text("settings")
    os.chown(f, 65534, 65534)
    os.setxattr(f, "user.fixture", b"value")
    subprocess.run(["setfacl", "-m", "u:12345:r--", f], check=True)
    for folder, count in [("opt/sample", 3170), ("var/lib/azazel", 725), ("delivery", 704)]:
        for i in range(count):
            (src / folder / str(i)).touch()
    with (src / "delivery/blob").open("wb") as stream:
        stream.truncate(525 << 20)
elif mode == "capture":
    run = lambda: t.capture(src, vol, plan, 1 << 30)
    mounts = t.read_mounts()
    t.check(all(src / n in mounts for n in t.CUT), "real cuts")
    refuse(lambda: t.inventory(src, *plan["R"], {src / "opt/sample": []}), "boundary")
    bad = src / "opt/sample/bad"
    bad.hardlink_to(src / "opt/sample/config")
    refuse(run, "hardlink")
    bad.unlink()
    bad.symlink_to("/etc")
    refuse(run, "link or special")
    bad.unlink()

    refuse(lambda: t.validate(dict(plan, R=(["var/lib/azazel"], {}, []))), "runtime")
    refuse(lambda: t.validate(dict(plan, offline=(["opt/sample/config"], {}, []))), "overlap")
    refuse(lambda: t.validate(dict(plan, R=(["opt/sample"], {}, []))), "old slot")
    for item in t.REQUIRED_R:
        p = src / item
        p.unlink()
        refuse(run, "incomplete runtime")
        p.write_bytes(b"synthetic")
    refuse(lambda: t.capture(src, vol, plan, 1000), "budget")
    trusted = run()
    for k in t.ROLES:
        with tarfile.open(vol / "capture" / (k + ".tar")) as archive:
            t.check(all(m.name != sock and t.valid(m.name) for m in archive), "omissions")
    (base / "trust").write_text(trusted)
elif mode == "restore":
    trusted = (base / "trust").read_text()
    refuse(lambda: t.rehearse(vol, dest, "0"*64, plan), "trust")
    other = dict(plan, offline=(["other"], {}, []))
    refuse(lambda: t.rehearse(vol, dest, trusted, other), "changed plan")
    if sys.argv[2] == "bad":
        refuse(lambda: t.rehearse(vol, dest, trusted, plan), "digest")
        t.check(not any(dest.iterdir()), "partial restore")
    else:
        t.rehearse(vol, dest, trusted, plan)
        t.check(not (dest / "var").exists() and not (dest / "delivery").exists(), "R only")
        refuse(lambda: t.rehearse(vol, dest, trusted, plan), "stage")
        for n in t.REQUIRED_R:
            t.check((dest / n).read_bytes() == b"synthetic", "runtime files")
        print("R only, ownership, ACL, xattr, links and hashes verified")
else:
    raise ValueError("mode")
