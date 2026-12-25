"""Synthetic tests. No hardware lookup or elevated operations."""
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import placement as w

size=2048*512*1024
manifest=("cf20-place/v1\n"+"a"*64+"\n"+"b"*64+"\n"+str(size)+"\n").encode()
assert w.params(manifest)==("a"*64,"b"*64,size)
info=dict(DeviceIdentifier="disk12",WholeDisk=True,Internal=False,BusProtocol="USB",
          VirtualOrPhysical="Physical",TotalSize=size,DeviceBlockSize=512,Content="FDisk_partition_scheme")
part=dict(DeviceIdentifier="disk12s1",Content="Apple_HFS")
row=dict(DeviceIdentifier="disk12",Size=size,Partitions=[part])
sub=dict(ParentWholeDisk="disk12",VolumeName="SyntheticVolume")
def reject(fn,*args):
    try: fn(*args)
    except ValueError: return
    raise RuntimeError("invalid placement accepted")
for key, bad in dict(Internal=True,WholeDisk=False,VirtualOrPhysical="Virtual",
                     BusProtocol="PCI",TotalSize=size+1,DeviceBlockSize=4096,
                     MountPoint="/Volumes/other",Content="GUID_partition_scheme").items():
    reject(w.candidate,dict(info,**{key:bad}),size,True)
def call(rows, child, expected=False):
    with patch.object(w,"diskutil",side_effect=lambda *a: {"AllDisksAndPartitions":rows} if a[0]=="list" else
                      (info if a[2]=="disk12" else child)):
        if expected: assert w.locate(size,True,w.hashlib.sha256(b"SyntheticVolume").hexdigest())=="disk12"
        else: reject(w.locate,size,True,w.hashlib.sha256(b"SyntheticVolume").hexdigest())
call([row],sub,True)
call([],sub)
call([row,row],sub)
call([row],dict(sub,MountPoint="/Volumes/SyntheticVolume"))
call([row],dict(sub,VolumeName="other"))
call([row],dict(sub,ParentWholeDisk="disk1"))
reject(w.params,manifest+b"bad")
print("SUPERVISOR-SELECTION-PASS")

from unittest.mock import MagicMock
import io
import tempfile
import hashlib
import os
import stat
from types import SimpleNamespace
with tempfile.TemporaryDirectory() as private:
    saved=os.getcwd()
    os.chdir(private)
    try:
        label=Path("volume.label")
        label.write_bytes(b"SyntheticVolume")
        label.chmod(0o644)
        reject(w.private_label,os.getuid())
        label.chmod(0o600)
        reject(w.private_label,os.getuid()+1)
        assert w.private_label(os.getuid())==hashlib.sha256(label.read_bytes()).hexdigest()
        print("LABEL-CUSTODY-PASS")
        Path("identity.pin").write_bytes(b"fixture")
        pin=hashlib.sha256(b"fixture").hexdigest()
        data=manifest.replace(b"a"*64,pin.encode())
        Path("placement.txt").write_bytes(data)
        Path("verified.txt").write_text("b"*64+"  combined.img\n")
        with open("combined.img","xb") as fp: fp.truncate(size)
        signature=hashlib.sha256(data).hexdigest()
        original=os.fstat
        def attrs(fd):
            st=original(fd)
            return SimpleNamespace(st_mode=st.st_mode,st_uid=101,st_nlink=st.st_nlink,st_size=st.st_size)
        proc=MagicMock()
        proc.poll.return_value=None
        def pretend(*args):
            assert args[2].node=="/dev/rdisk12" and args[3]().binding==args[2]
            return "PROVISIONAL"
        inventory=Path("verified.txt").read_bytes()
        ih=hashlib.sha256(inventory).hexdigest()
        plan=f"cf20-replica/v1\n{ih}\n4194304\n67108864\n".encode()
        assert w.replica_plan(plan,inventory,"b"*64,size)==(ih,4194304,67108864)
        for bad in (plan+b"extra",plan.replace(b"4194304",b"0"),plan.replace(b"67108864",b"1"),plan.replace(b"v1",b"v2")):
            reject(w.replica_plan,bad,inventory,"b"*64,size)
        reject(w.replica_plan,plan,inventory+b"x","b"*64,size)
        reject(w.replica_plan,plan,inventory,"a"*64,size)
        reject(w.replica_plan,plan,inventory,"b"*64,512)
        actual_open=os.open
        def raw(path,flags):
            if path=="volume.label": return actual_open(path,flags)
            if path=="combined.img":
                assert flags==os.O_RDONLY|os.O_NOFOLLOW
                return os.dup(src.fileno())
            assert path=="/dev/rdisk12" and flags==os.O_RDWR|os.O_NOFOLLOW
            return os.dup(src.fileno())
        with open("combined.img","r+b") as src, patch.object(sys,"platform","darwin"), patch.object(os,"geteuid",return_value=0), patch.dict(os.environ,{"SUDO_UID":"101","SUDO_GID":"20"}), patch.object(Path,"lstat",return_value=SimpleNamespace(st_uid=0,st_mode=0o700)), patch.object(os,"lstat",return_value=SimpleNamespace(st_mode=stat.S_IFCHR,st_rdev=17)), patch.object(os,"fstat",side_effect=attrs), patch.object(os,"open",side_effect=raw) as opened, patch.object(w,"locate",return_value="disk12"), patch.object(w.subprocess,"Popen",return_value=proc), patch.object(w,"response",side_effect=[b"REGISTERED",b"CLAIMED"]*2), patch.object(w,"pulse",side_effect=[10,11,12,12,12,12]), patch.object(w,"place",side_effect=pretend):
            reject(w.main,"place","0"*64)
            reject(w.main,"place",signature)
            assert all(c.args[0]=='volume.label' for c in opened.call_args_list)
            w.main("place",signature)
            assert [c.args[0] for c in opened.call_args_list if c.args[0]!="volume.label"]==["combined.img","/dev/rdisk12"]
            def readonly(path,flags):
                if path=="volume.label": return actual_open(path,flags)
                assert path=="/dev/rdisk12" and flags==os.O_RDONLY|os.O_NOFOLLOW
                return os.dup(src.fileno())
            opened.side_effect=readonly
            with patch.object(w,"response",side_effect=[b"REGISTERED",b"CLAIMED"]),patch.object(w,"pulse",return_value=12),patch.object(w,"take_replica") as copy:
                reject(w.main,"replica",signature)
                reject(w.main,"place",signature,"c"*64)
                copy.assert_not_called()
                w.main("replica",signature,"c"*64)
                copy.assert_called_once()
                assert copy.call_args.args[-1]=="c"*64
                assert copy.call_args.args[3:5]==(101,20)
    finally:
        os.chdir(saved)
print("SUPERVISOR-MOCK-PASS")
