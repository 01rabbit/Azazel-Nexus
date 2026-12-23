"""Feed physical keyboard events to the exact read-only USB build."""
import hashlib
from pathlib import Path
import socket
import subprocess
import sys
import time

mode = sys.argv[1]
assert mode in ("deny","acquire")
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
    end = time.monotonic()+(900 if mode == "scale" else (650 if token=="CAP-CLOSED-UNSIGNED" else 80))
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
    send(str(Path("internal.img").stat().st_size))
    wait("CAP-USB")
    send(usb)
    wait("CAP-STORE-UUID")
    send(Path("uuid").read_text().strip().replace("-",""))
    wait("CAP-ESP-SHA256")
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
    send(key)
    wait("CAP-TYPE-CAPTURE-TO-WRITE")
    send("capture" if mode == "acquire" else "cancel")
    wait("CAP-CLOSED-UNSIGNED" if mode=="acquire" else "CAP-STOP-ValueError")
    assert vm.wait(timeout=30) == 0
except Exception:
    print(log.read_text(errors="ignore")[-1800:])
    raise
finally:
    if vm.poll() is None:
        vm.kill()
        vm.wait()
