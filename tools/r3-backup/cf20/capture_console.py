"""Dedicated offline console. Pre-authorized, physically isolated D6 session only."""
import sys
sys.path.insert(0, "/")
import os
import signal
import termios
import time
import re
from pathlib import Path
from capture_writer import check, command, capture, private, M


def event(name):
    print(name, flush=True)
    print(name, file=sys.stderr, flush=True)


def answer(name):
    event("CAP-" + name)
    return input()


def ro(dev):
    return command("blockdev", "--getro", dev).strip() == b"1"


def check_source(src, size):
    check(ro(src) and int(command("blockdev", "--getsize64", src)) == size)
    check(len(Path("/proc/swaps").read_text().splitlines()) == 1)
    root = Path("/sys/class/block", Path(src).name).resolve(strict=True)
    check(not any(re.fullmatch("usb[0-9]+", x) for x in root.parts))
    check(not (root/"partition").exists() and not any((root/"slaves").iterdir()))
    mounted = {s.split()[2] for s in Path("/proc/self/mountinfo").read_text().splitlines()}
    for row in [root] + [p.parent for p in root.glob("*/partition")]:
        check(not any((row/"holders").iterdir()) and (row/"ro").read_text().strip()=="1")
        check((row/"dev").read_text().strip() not in mounted)


def main():
    os.umask(0o077)
    check(len(os.getrandom(1, os.GRND_NONBLOCK)) == 1)
    termios.tcgetattr(sys.stdin.fileno())
    source = answer("INTERNAL")
    check(re.fullmatch(r"sd[a-z]|nvme[0-9]+n[0-9]+", source))
    src = "/dev/" + source
    size = int(answer("SOURCE-BYTES"))
    check(0 < size < 10**18 and size % 512 == 0)
    check_source(src, size)
    out = answer("USB")
    check(re.fullmatch("sd[a-z]", out) and out != source)
    sysdev = Path("/sys/class/block", out).resolve(strict=True)
    check(any(re.fullmatch("usb[0-9]+", x) for x in sysdev.parts))
    check(sorted(x.parent.name for x in sysdev.glob("*/partition")) == [out+"1", out+"2"])
    disk = "/dev/"+out
    esp, store = disk+"1", disk+"2"
    check(all(ro(d) for d in (src,disk,esp,store)))
    def identity(d):
        path = Path("/sys/class/block", Path(d).name).resolve(strict=True)
        return (path, os.stat(d).st_rdev, (path/"diskseq").read_text())
    pinned = (identity(src),identity(disk),os.stat(store).st_rdev)
    uuid = answer("STORE-UUID")
    check(re.fullmatch("[0-9a-f]{32}", uuid))
    def volume():
        check(command("blkid","-p","-s","TYPE","-o","value",store).strip()==b"ext4")
        check(command("blkid","-p","-s","UUID","-o","value",store).decode().strip().replace("-","")==uuid)
    volume()
    check(int(command("blockdev","--getsize64",esp)) == 1024*M)
    pin = answer("ESP-SHA256")
    check(re.fullmatch("[0-9a-f]{64}",pin))
    check(command("sha256sum",esp).decode().split()[0] == pin)
    generation = answer("GENERATION")
    check(re.fullmatch("[1-9][0-9]{0,17}",generation))
    budget = int(answer("CEILING-MIB"))
    reserve = int(answer("RESERVE-MIB"))
    check(16 < budget < 10**9 and 0 < reserve < 10**9)
    command("mount","-t","ext4","-o","ro,noload,nodev,nosuid,noexec",store,"/vault")
    try:
        check(private(os.stat("/vault")))
        check(not os.path.lexists("/vault/pending-"+generation))
        check(os.stat("/vault").st_dev == pinned[2])
    finally:
        command("umount","/vault")
    command("stty","-echo")
    try:
        secret = answer("NEW-KEY-HEX")
        check(re.fullmatch("[0-9a-f]{64}",secret) and secret == answer("CONFIRM-KEY"))
    finally:
        command("stty","echo")
    check(answer("TYPE-CAPTURE-TO-WRITE") == "capture")
    check_source(src,size)
    check((identity(src),identity(disk),os.stat(store).st_rdev)==pinned)
    volume()
    check(ro(esp) and ro(store) and ro(disk))
    check(command("sha256sum",esp).decode().split()[0] == pin)
    check((identity(src),identity(disk),os.stat(store).st_rdev)==pinned)
    try:
        command("blockdev","--setrw",disk)
        command("blockdev","--setro",esp)
        command("blockdev","--setrw",store)
        check(ro(esp) and not ro(store) and ro(src))
        command("mount","-t","ext4","-o","rw,nodev,nosuid,noexec",store,"/vault")
        try:
            receipt = capture(src,"/vault",source_id=pinned[0][1],store_id=pinned[2],raw=size,
                    generation=generation,key=bytes.fromhex(secret),ceiling=budget*M,reserve=reserve*M)
        finally:
            command("umount","/vault")
    finally:
        command("blockdev","--setro",disk)
        command("blockdev","--setro",store)
    check(all(ro(d) for d in (src,esp,disk,store)))
    check(type(receipt) is tuple and len(receipt) == 2)
    document, raw_hash = receipt
    check(all(type(value) is str and re.fullmatch("[a-f0-9]{64}", value) for value in receipt))
    # The init EXIT trap powers off immediately on return. No storage is
    # mounted here. Discard keystrokes queued during acquisition.
    # No acquisition operation remains. Interrupts cannot acknowledge a receipt,
    # including during the backoff after a terminal EOF.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    first = True
    while True:
        try:
            event("CAP-DOCUMENT-" + document)
            event("CAP-RAW-" + raw_hash)
            if first:
                event("CAP-CLOSED-UNSIGNED")
                first = False
            event("Record both receipts privately. Type done, then Enter to power off.")
            event("CAP-RECEIPT-HOLD")
            if input() == "done":
                break
        except EOFError:
            # Ctrl-D is not consent. Avoid a busy loop on persistent EOF.
            time.sleep(1)
    event("CAP-RECEIPT-ACK")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        event("CAP-STOP-" + type(exc).__name__ + "-" + str(exc.__traceback__.tb_next.tb_lineno if exc.__traceback__.tb_next else 0))
        raise SystemExit(1)
