"""No device access: simulated monitor plus anonymous regular files."""
from dataclasses import replace
from pathlib import Path
import hashlib
import runpy
from tempfile import TemporaryFile
from unittest.mock import patch

base=Path(__file__).parent
m=runpy.run_path(str(base/"direct_mac.py"))
transfer=runpy.run_path(str(base/"direct_transfer.py"))["transfer"]
size=(4<<20)+512
a=m["Binding"]("1"*64,12,14,size,512,"/dev/rdisk77")
b=replace(a,registry_entry=13,node="/dev/rdisk78",device_number=15)
obs=m["Observation"](a,True,True,True,True,True)
m["validate"](a)
assert m["safe"](a,obs)
for name in ("external_usb_whole","exclusive","unmounted","guard_healthy","unique"):
    assert not m["safe"](a,replace(obs,**{name:False}))
assert not m["safe"](b,obs)

def reject(fn,*args):
    try:
        fn(*args)
    except ValueError:
        return
    raise RuntimeError("required refusal missing")

for bad in (replace(a,node="/dev/rdisk77s1"),replace(a,sector=4096),
            replace(a,hardware="0"*64), replace(a,node="/dev/disk77")):
    reject(m["validate"],bad)
import sys, os, stat, fcntl, struct
from types import SimpleNamespace
with TemporaryFile() as source, TemporaryFile(buffering=0) as disk:
    source.write(b"H"+bytes(size-2)+b"T")
    source.flush()
    source.seek(0)
    pin=hashlib.sha256(source.read()).hexdigest()
    disk.write(b"x"*size)
    state=obs
    flags=os.O_RDWR
    sector=512
    blocks=size//512
    fail=None
    calls=[]
    original=os.fstat
    def node(mode=stat.S_IFCHR,ino=99,rdev=14):
        return SimpleNamespace(st_mode=mode,st_dev=7,st_ino=ino,st_rdev=rdev)
    current=seen=node()
    def control(fd,op,*args):
        calls.append(op)
        if op==fcntl.F_GETFL:
            return flags
        if op==51:
            raise OSError(25,"unsupported on raw device")
        assert op==48
        return -1 if op==fail else 0
    def geometry(fd,op,*args):
        if op==0x80186416:
            calls.append(op)
            assert args==(bytearray(struct.pack("=QQI4x",0,size,0)),True)
            return -1 if op==fail else 0
        if op==0x40046418:
            return struct.pack("=I",sector)
        assert op==0x40086419
        return struct.pack("=Q",blocks)
    def observe():
        return state
    def start():
        return m["bind"](disk,a,observe,True)
    with patch.object(sys,"platform","darwin"):
        try:
            transfer(source,disk,size,pin,lambda:True,raw=True)
        except ValueError:
            pass
        else:
            raise RuntimeError("regular raw target accepted")
        with patch("os.lstat",side_effect=lambda path:current), patch("os.fstat",side_effect=lambda fd:seen if fd==disk.fileno() else original(fd)), patch("fcntl.ioctl",side_effect=geometry), patch("fcntl.fcntl",side_effect=control):
            for seen in (node(stat.S_IFREG),node(ino=88),node(rdev=15)):
                reject(start)
            seen=node()
            flags=os.O_RDONLY
            reject(start)
            flags=os.O_RDWR
            sector=4096
            reject(start)
            sector=512
            blocks-=1
            reject(start)
            blocks+=1
            fail=48
            reject(start)
            fail=None
            for invalid in (replace(obs,guard_healthy=False), replace(obs,binding=b),
                            replace(obs,exclusive=False), replace(obs,unique=False),
                            replace(obs,unmounted=False), None):
                lease=start()
                state=invalid
                assert not lease()
                state=obs
                assert not lease()
            print("STALE-LEASE-REJECTED")
            fail=0x80186416
            reject(m["place"],source,disk,a,observe,pin,transfer)
            fail=None
            calls.clear()
            assert m["place"](source,disk,a,observe,pin,transfer)=="PROVISIONAL"
            assert calls==[fcntl.F_GETFL,48,0x80186416]
            reject(m["audit"],disk,a,observe,pin)
            flags=os.O_RDONLY
            calls.clear()
            m["audit"](disk,a,observe,pin)
            assert calls==[fcntl.F_GETFL,48]
            reject(m["audit"],disk,a,observe,"0"*64)
            state=replace(obs,binding=b)
            current=seen=node(rdev=15)
            flags=os.O_RDONLY
            reject(m["confirm"],disk,a,a,observe,pin)
            reject(m["confirm"],disk,a,replace(b,hardware="2"*64),observe,pin)
            m["confirm"](disk,a,b,observe,pin)
            disk.seek(0)
            disk.write(b"!")
            reject(m["confirm"],disk,a,b,observe,pin)
print("SIMULATED-CUSTODY-PASS")
