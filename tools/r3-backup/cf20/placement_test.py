"""Synthetic tests. No hardware lookup or elevated operations."""
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import placement as w

size=2048*512*1024
manifest=("cf20-place/v1\n"+"a"*64+"\n"+"b"*64+"\n"+str(size)+"\n").encode()
assert w.params(manifest)==("a"*64,"b"*64,size)
info=dict(DeviceIdentifier="disk12",Whole=True,Internal=False,BusProtocol="USB",
          VirtualOrPhysical="Physical",TotalSize=size,DeviceBlockSize=512,Content="FDisk_partition_scheme")
part=dict(DeviceIdentifier="disk12s1",Content="Apple_HFS")
row=dict(DeviceIdentifier="disk12",Size=size,Partitions=[part])
sub=dict(ParentWholeDisk="disk12",VolumeName="extra-SSD")
def reject(fn,*args):
    try: fn(*args)
    except ValueError: return
    raise RuntimeError("invalid placement accepted")
for key, bad in dict(Internal=True,Whole=False,VirtualOrPhysical="Virtual",
                     BusProtocol="PCI",TotalSize=size+1,DeviceBlockSize=4096,
                     MountPoint="/Volumes/other",Content="GUID_partition_scheme").items():
    reject(w.candidate,dict(info,**{key:bad}),size,True)
def call(rows, child, expected=False):
    with patch.object(w,"diskutil",side_effect=lambda *a: {"AllDisksAndPartitions":rows} if a[0]=="list" else
                      (info if a[2]=="disk12" else child)):
        if expected: assert w.locate(size,True)=="disk12"
        else: reject(w.locate,size,True)
call([row],sub,True)
call([],sub)
call([row,row],sub)
call([row],dict(sub,MountPoint="/Volumes/extra-SSD"))
call([row],dict(sub,VolumeName="other"))
call([row],dict(sub,ParentWholeDisk="disk1"))
reject(w.params,manifest+b"bad")
print("SUPERVISOR-SELECTION-PASS")
