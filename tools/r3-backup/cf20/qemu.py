"""Feed physical keyboard events to the exact read-only USB build."""
import hashlib
from pathlib import Path
import socket
import subprocess
import sys
import time

mode = sys.argv[1]
assert mode in ("reject", "good", "control", "scale")
log = Path(mode + ".log")
log.touch()
sock = Path(mode + ".sock")
cmd = """qemu-system-x86_64 -machine q35,smm=on,accel=tcg -cpu max -m 2048 -nic none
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
    end = time.monotonic()+(900 if mode == "scale" else 140)
    while time.monotonic()<end and vm.poll() is None:
        data = log.read_text(errors="ignore")
        if token in data:
            print(token, flush=True)
            return
        if "Kernel panic" in data or "CF20-HALT" in data:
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
    if mode == "control":
        wait("CF20-RO-FAILED")
        assert vm.wait(timeout=25) == 0
        assert "CF20-SELECT" not in log.read_text(errors="ignore")
        sys.exit(0)
    wait("CF20-SELECT")
    for dev in ("sda", "sdb"):
        wait("CF20-BEFORE-"+dev+"-0")
    client = socket.socket(socket.AF_UNIX)
    client.connect(str(sock))
    import re
    parts = re.findall("CF20-PART-(sd[a-z]2)", log.read_text(errors="ignore"))
    assert len(set(parts)) == 1, parts
    send(parts[0])
    wait("CF20-PIN")
    if mode == "scale":
        pin = Path("disk.pin").read_text().strip()
        assert len(pin) == 64
    else:
        with open("disk", "rb") as f:
            pin = hashlib.file_digest(f, "sha256").hexdigest()
    send(pin if mode in ("good", "scale") else "0"*64)
    if mode in ("good", "scale"):
        wait("CF20-UNLOCK")
        send("disk" if mode == "scale" else " fixture ")
        wait("CF20-RAM-RESTORE-PASS")
        send("")
    else:
        wait("CF20-PIN-REJECT")
        assert "CF20-UNLOCK" not in log.read_text(errors="ignore")
    assert vm.wait(timeout=25) == 0
except Exception:
    print(log.read_text(errors="ignore")[-6000:])
    subprocess.run(["tail","-40",str(log)])
    raise
finally:
    if vm.poll() is None:
        vm.kill()
        vm.wait()
