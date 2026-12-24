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
with TemporaryFile() as source, TemporaryFile() as disk:
    source.write(b"H"+bytes(size-2)+b"T")
    source.flush()
    source.seek(0)
    pin=hashlib.sha256(source.read()).hexdigest()
    disk.write(b"x"*size)
    state=[obs]
    def mockbind(fp,expected,observe,writable):
        return lambda:m["safe"](expected,observe())
    with patch.dict(m["place"].__globals__,{"bind":mockbind}), patch("fcntl.fcntl",return_value=0):
        m["place"](source,disk,a,lambda:state[0],pin,transfer)
        state[0]=replace(obs,binding=b)
        reject(m["confirm"],disk,a,a,lambda:obs,pin)
        reject(m["confirm"],disk,a,replace(b,hardware="2"*64),lambda:state[0],pin)
        m["confirm"](disk,a,b,lambda:state[0],pin)
        disk.seek(0)
        disk.write(b"!")
        reject(m["confirm"],disk,a,b,lambda:state[0],pin)
print("SIMULATED-CUSTODY-PASS")
