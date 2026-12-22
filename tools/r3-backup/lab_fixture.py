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
link = "opt/azazel-nexus/venv/python"
plan = {"R": (list(t.ROOTS["R"]), {link: "/usr/bin/python3"}, []),
        "S": (list(t.ROOTS["S"]), {}, [sock]), "offline": (["delivery"], {}, [])}
import lab_media
mode = sys.argv[1]
if mode != "seed":
    expected = lab_media.stage(mode, t.validate(plan))
if mode in ("reserve", "preformat", "enroll"):
    sys.exit(0)


def refuse(fn, reason):
    try:
        fn()
    except ValueError as error:
        if str(error) != reason:
            raise
        print("refused", reason)
    else:
        raise RuntimeError("unexpected acceptance")


if mode in ("capture", "restore"):
    from dataclasses import replace
    authority = lab_media.authority()
    wrong = replace(authority, public=bytes(32))

if mode == "seed":
    for roots, _, _ in plan.values():
        for n in roots:
            (src / n).mkdir(parents=True, exist_ok=True)
    for item in t.REQUIRED_R:
        p = src / item
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"synthetic")
    for d in ["opt/azazel-nexus/venv", "var/lib/azazel/run", "delivery", *t.CUT]:
        (src / d).mkdir(parents=True, exist_ok=True)
    for n in t.CUT:
        (src / n / "excluded").write_text("protected fixture")
    (src / link).symlink_to("/usr/bin/python3")
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(str(src / sock))
    (src / "var/lib/azazel/history").write_text("never restore")
    (src / "etc/azazel/test").write_text("private fixture")
    (src / "etc/azazel/ui").mkdir()
    (src / "etc/azazel/ui/display.ini").write_text("display")
    (src / "etc/azazel/ui/checkpoint").write_text("retain")
    f = src / "opt/azazel-nexus/venv/config"
    f.write_text("settings")
    os.chown(f, 65534, 65534)
    os.setxattr(f, "user.fixture", b"value")
    subprocess.run(["setfacl", "-m", "u:12345:r--", f], check=True)
    for folder, count in [("opt/azazel-nexus/venv", 3170), ("var/lib/azazel", 725), ("delivery", 704)]:
        for i in range(count):
            (src / folder / str(i)).touch()
    with (src / "delivery/blob").open("wb") as stream:
        stream.truncate(525 << 20)
elif mode == "capture":
    run = lambda: t.capture(src, vol, plan, 1 << 30, authority=authority, expected=expected)
    mounts = t.read_mounts()
    t.check(all(src / n in mounts for n in t.CUT), "real cuts")
    refuse(lambda: t.inventory(src, *plan["R"], {src / "opt/azazel-nexus/venv": []}), "boundary")
    bad = src / "opt/azazel-nexus/venv/bad"
    bad.hardlink_to(src / "opt/azazel-nexus/venv/config")
    refuse(run, "hardlink")
    bad.unlink()
    bad.symlink_to("/etc")
    refuse(run, "link or special")
    bad.unlink()

    refuse(lambda: t.validate(dict(plan, R=(["var/lib/azazel"], {}, []))), "runtime")
    refuse(lambda: t.validate(dict(plan, offline=(["opt/azazel-nexus/venv/config"], {}, []))), "overlap")
    refuse(lambda: t.validate(dict(plan, R=(["opt/azazel-nexus/venv"], {}, []))), "old slot")
    for item in t.REQUIRED_R:
        p = src / item
        p.unlink()
        refuse(run, "incomplete runtime")
        p.write_bytes(b"synthetic")
    refuse(lambda: t.capture(src, vol, plan, 1000, authority=authority, expected=expected), "budget")
    refuse(lambda: t.capture(src, vol, plan, 1 << 30, authority=authority, expected="other"), "identity")
    for roots in ([t.EDGE], list(t.ROOTS["R"]) + ["usr/bin"]):
        refuse(lambda: t.validate(dict(plan, R=(roots, {}, []))), "role roots")
    swapped = dict(plan, R=plan["S"], S=plan["R"])
    refuse(lambda: t.validate(swapped), "runtime")
    misplaced = dict(plan, R=(list(t.ROOTS["R"]) + ["etc/azazel"], {}, []),
                     S=(list(t.ROOTS["S"])[1:], {}, [sock]))
    refuse(lambda: t.validate(misplaced), "role roots")
    from dataclasses import replace
    refuse(lambda: t.capture(src, vol, plan, 1 << 30,
           authority=authority, expected=replace(expected, plan="0"*64)), "registration plan")
    unsigned = replace(expected, enrollment=None)
    refuse(lambda: t.capture(src, vol, plan, 1 << 30, authority=authority, expected=unsigned),
           "media registration rejected")
    altered = dict(plan, S=(plan["S"][0], {}, [sock, sock]))
    fake = replace(expected, plan=t.validate(altered))
    refuse(lambda: t.capture(src, vol, altered, 1 << 30, authority=authority, expected=fake),
           "media registration rejected")
    t.check(not (vol / "capture").exists(), "early write")
    extra = src / "etc/azazel/ui/display.ini.old"
    extra.touch()
    refuse(run, "config coverage")
    extra.unlink()
    refuse(lambda: t.capture(src, vol, plan, 1 << 30, authority=wrong, expected=expected),
           "media registration rejected")
    t.check(not (vol / "capture").exists(), "authority write")
    trusted = run()
    for k in t.ROLES:
        with tarfile.open(vol / "capture" / (k + ".tar")) as archive:
            t.check(all(m.name != sock and t.valid(m.name) for m in archive), "omissions")
    (base / "trust").write_text(trusted)
elif mode == "restore":
    from dataclasses import replace
    trusted = (base / "trust").read_text()
    refuse(lambda: t.rehearse(vol, dest, trusted, plan, authority=wrong, expected=expected),
           "media registration rejected")
    t.check(not any(dest.iterdir()), "authority restore")
    altered = dict(plan, S=(plan["S"][0], {}, [sock, sock]))
    for target, obj in ((plan, replace(expected, enrollment=None)),
                        (altered, replace(expected, plan=t.validate(altered)))):
        refuse(lambda: t.rehearse(vol, dest, trusted, target, authority=authority, expected=obj),
               "media registration rejected")
        t.check(not any(dest.iterdir()), "early restore")
    refuse(lambda: t.rehearse(vol, dest, "0"*64, plan, authority=authority, expected=expected), "trust")
    other = dict(plan, offline=(["other"], {}, []))
    refuse(lambda: t.rehearse(vol, dest, trusted, other, authority=authority, expected=expected), "role roots")
    if sys.argv[2] == "bad":
        refuse(lambda: t.rehearse(vol, dest, trusted, plan, authority=authority, expected=expected), "digest")
        t.check(not any(dest.iterdir()), "partial restore")
    else:
        t.rehearse(vol, dest, trusted, plan, authority=authority, expected=expected)
        t.check(not (dest / "var").exists() and not (dest / "delivery").exists(), "R only")
        refuse(lambda: t.rehearse(vol, dest, trusted, plan, authority=authority, expected=expected), "stage")
        for n in t.REQUIRED_R:
            t.check((dest / n).read_bytes() == b"synthetic", "runtime files")
        t.check((dest / "etc/azazel/ui/display.ini").read_text() == "display", "R config")
        t.check(not any((dest / n).exists() for n, r in t.FILES.items() if r == "S"), "S excluded")
        print("C double prime file split verified")
        print("R only, ownership, ACL, xattr, links and hashes verified")
else:
    raise ValueError("mode")
