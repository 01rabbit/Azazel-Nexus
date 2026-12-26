"""Feed physical keyboard events to the exact read-only USB build."""
import hashlib
from pathlib import Path
import socket
import subprocess
import sys
import time

mode = sys.argv[1]
assert mode in ("deny","acquire","size","uuid","pin","key")
log = Path(mode + ".log")
log.touch()
sock = Path(mode + ".sock")
cmd = """qemu-system-x86_64 -machine q35,smm=on,accel=tcg -cpu max -m 2048 -nic none -device virtio-rng-pci
-global driver=cfi.pflash01,property=secure,value=on
-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd
-drive if=pflash,format=raw,file=vars.fd -device qemu-xhci
-drive if=none,format=raw,readonly=off,file=combined.img,id=stick
-device usb-storage,drive=stick,bootindex=1
-drive file=internal.img,if=ide,format=raw,snapshot=off
-display none -no-reboot""".split()
cmd += ["-serial", "file:"+str(log), "-monitor", "unix:"+str(sock)+",server,nowait"]
if mode == "control":
    cmd = [arg.replace("combined.img", "control.img") for arg in cmd]
if mode == "scale":
    cmd = [arg.replace("combined.img", "usb.img").replace("internal.img", "source.img") for arg in cmd]
vm = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)
def wait(token):
    end = time.monotonic()+(900 if mode == "scale" else (650 if token=="CAP-CLOSED-UNSIGNED" else 160))
    while time.monotonic()<end and vm.poll() is None:
        data = log.read_text(errors="ignore")
        if token in data:
            print(token, flush=True)
            return
        if "Kernel panic" in data or "CF20-HALT" in data or "CAP-STOP-" in data:
            break
        time.sleep(0.3)
    if token not in log.read_text(errors="ignore"):
        raise ValueError(token)
    print(token, flush=True)
def send(value):
    time.sleep(0.3)
    for key in [*value, "ret"]:
        if key == " ": key = "spc"
        client.sendall(("sendkey "+key+" 40\n").encode())
        time.sleep(0.12)
def reject_at(stage, value):
    if mode == stage:
        send(value)
        wait("CAP-STOP-ValueError")
        assert vm.wait(timeout=30) == 0
        report = log.read_text(errors="ignore")
        for label in ("DOCUMENT", "RAW"):
            assert not re.findall("CAP-" + label + "-([a-f0-9]{64})", report)
        assert "CAP-TYPE-CAPTURE-TO-WRITE" not in report
        print("DENIED-"+stage)
        sys.exit(0)

try:
    wait("CF20-SECURE-BOOT")
    wait("CF20-CODEC-READY")
    wait("CAP-INTERNAL")
    import re
    client = socket.socket(socket.AF_UNIX)
    client.connect(str(sock))
    parts = set(re.findall("CF20-PART-(sd[a-z])2", log.read_text(errors="ignore")))
    assert len(parts) == 1
    usb = parts.pop()
    send("sdb" if usb == "sda" else "sda")
    wait("CAP-SOURCE-BYTES")
    reject_at("size","512")
    send(str(Path("internal.img").stat().st_size))
    wait("CAP-USB")
    send(usb)
    wait("CAP-STORE-UUID")
    reject_at("uuid","0"*32)
    send(Path("uuid").read_text().strip().replace("-",""))
    wait("CAP-ESP-SHA256")
    reject_at("pin","0"*64)
    send(Path("esp.pin").read_text().strip())
    wait("CAP-GENERATION")
    send("1")
    wait("CAP-CEILING-MIB")
    send("96")
    wait("CAP-RESERVE-MIB")
    send("8")
    key = Path("key").read_bytes().hex()
    wait("CAP-NEW-KEY-HEX")
    send(key)
    wait("CAP-CONFIRM-KEY")
    reject_at("key","0"*64)
    send(key)
    wait("CAP-TYPE-CAPTURE-TO-WRITE")
    send("capture" if mode == "acquire" else "cancel")
    wait("CAP-CLOSED-UNSIGNED" if mode=="acquire" else "CAP-STOP-ValueError")
    if mode == "acquire":
        wait("CAP-RECEIPT-HOLD")
        before = log.read_text(errors="ignore")
        for label in ("DOCUMENT", "RAW"):
            assert re.search("CAP-" + label + "-([a-f0-9]{64})", before)
        assert vm.poll() is None and "CF20-HALT" not in before
        client.sendall(b"sendkey ctrl-d 40\n")
        time.sleep(0.25)
        client.sendall(b"sendkey ctrl-c 40\n")
        time.sleep(0.25)
        client.sendall(b"sendkey ctrl-c 40\n")
        time.sleep(1.5)
        assert vm.poll() is None and log.read_text(errors="ignore").count("CAP-RECEIPT-HOLD") >= 2
        send("")
        send("wrong")
        time.sleep(1)
        held = log.read_text(errors="ignore")
        assert held.count("CAP-RECEIPT-HOLD") >= 4
        assert vm.poll() is None and "CAP-RECEIPT-ACK" not in held
        send("done")
        wait("CAP-RECEIPT-ACK")
    assert vm.wait(timeout=30) == 0
    report = log.read_text(errors="ignore")
    for label in ("DOCUMENT", "RAW"):
        found = set(re.findall("CAP-" + label + "-([a-f0-9]{64})", report))
        if mode == "acquire":
            value, = found
            with Path(label+".receipt").open("x") as out:
                print(value, file=out)
        else:
            assert not found
    if mode != "acquire":
        print("DENIED-"+mode)
except Exception:
    print(log.read_text(errors="ignore")[-1800:])
    raise
finally:
    if vm.poll() is None:
        vm.kill()
        vm.wait()
