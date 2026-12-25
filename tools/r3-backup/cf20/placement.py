"""Mac placement supervisor. Run only from a reviewed root-owned private bundle."""
import hashlib
import os
from pathlib import Path
import plistlib
import re
import select
import signal
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from direct_mac import Binding, Observation, audit, place, confirm, check
from direct_transfer import transfer


def diskutil(*args):
    return plistlib.loads(subprocess.check_output(
        ["/usr/sbin/diskutil", *args], timeout=20, env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin"}))


def candidate(info, size, initial):
    name = info.get("DeviceIdentifier", "")
    check(re.fullmatch(r"disk[1-9][0-9]*", name))
    check(info.get("WholeDisk") is True and info.get("Internal") is False)
    check(info.get("BusProtocol") == "USB" and info.get("VirtualOrPhysical") == "Physical")
    check(info.get("TotalSize") == size and info.get("DeviceBlockSize") == 512)
    check(not info.get("MountPoint"))
    if initial:
        check(info.get("Content") == "FDisk_partition_scheme")
    else:
        check(info.get("Content") == "GUID_partition_scheme")
    return name


def locate(size, initial, label):
    entries = diskutil("list", "-plist", "external", "physical")["AllDisksAndPartitions"]
    found = []
    for row in entries:
        name = row["DeviceIdentifier"]
        check(re.fullmatch(r"disk[0-9]+", name))
        if row.get("Size") != size:
            continue
        info = diskutil("info", "-plist", name)
        check(candidate(info, size, initial) == name)
        parts = row["Partitions"]
        check(len(parts) == (1 if initial else 2))
        for index, part in enumerate(parts,1):
            child = name + "s" + str(index)
            check(part["DeviceIdentifier"] == child)
            sub = diskutil("info", "-plist", child)
            check(sub["ParentWholeDisk"] == name and not sub.get("MountPoint"))
            if initial:
                check(part["Content"] == "Apple_HFS" and hashlib.sha256(sub.get("VolumeName","").encode()).hexdigest()==label)
        found.append(name)
    check(len(found) == 1)
    return found[0]


def response(proc):
    check(proc.poll() is None and select.select([proc.stdout],[],[],10)[0])
    line = proc.stdout.readline(80)
    check(line.endswith(b"\n") and proc.poll() is None)
    return line.strip()


def pulse(proc):
    proc.send_signal(signal.SIGUSR2)
    line = response(proc)
    check(re.fullmatch(rb"LIVE [1-9][0-9]*",line))
    return int(line.split()[1])


def params(data):
    lines = data.decode("ascii").splitlines()
    check(len(lines)==4 and lines[0]=="cf20-place/v1")
    check(all(re.fullmatch("[a-f0-9]{64}",x) for x in lines[1:3]))
    check(re.fullmatch("[1-9][0-9]{9,14}",lines[3]))
    size=int(lines[3])
    check(size%512==0)
    return lines[1],lines[2],size


def private_label(uid):
    with os.fdopen(os.open("volume.label",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as fp:
        st=os.fstat(fp.fileno())
        check(stat.S_ISREG(st.st_mode) and st.st_uid==uid and st.st_nlink==1)
        check(stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=512)
        raw=fp.read(513)
        check(len(raw)==st.st_size)
        label=raw.removesuffix(b"\n")
        check(label and not any(c in label for c in (b"\n",b"\r",b"\0")))
        return hashlib.sha256(label).hexdigest()


def replica_plan(record, inventory, image, length):
    # Pin from a separately held plan, never the medium being copied.
    fields = record.decode("ascii").splitlines()
    check(len(fields)==4 and fields[0]=="cf20-replica/v1")
    check(hashlib.sha256(inventory).hexdigest()==fields[1])
    check(inventory.splitlines()[0]==(image+"  combined.img").encode())
    check(all(re.fullmatch("[1-9][0-9]{0,17}", x) for x in fields[2:]))
    budget,reserve=map(int,fields[2:])
    check(budget<=length and reserve>=64*1024**2)
    return fields[1],budget,reserve


def take_replica(media,expected,observe,uid,gid,image,plan_pin):
    # Drop privileges irreversibly before opening any output.
    check(uid>0 and gid>0)
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    check(os.getuid()==os.geteuid()==uid and os.getgid()==os.getegid()==gid)
    os.umask(0o077)
    here=os.stat(".")
    check(here.st_uid==uid and stat.S_IMODE(here.st_mode)==0o700)
    check(here.st_dev==os.stat("/System/Volumes/Data").st_dev)
    data=diskutil("info","-plist","/System/Volumes/Data")
    check(data.get("Internal") is True and data.get("FilesystemType")=="apfs")
    def read_private(name):
        with os.fdopen(os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as fp:
            st=os.fstat(fp.fileno())
            check(stat.S_ISREG(st.st_mode) and st.st_uid==uid and st.st_nlink==1)
            check(0<st.st_size<=2048 and not st.st_mode&0o077)
            return fp.read()
    plan=read_private("replica.plan")
    check(hashlib.sha256(plan).hexdigest()==plan_pin)
    inventory=read_private("verified.txt")
    pin,budget,reserve=replica_plan(plan,inventory,image,expected.length)
    from sparse_lab import from_descriptor
    dest=Path("replica")
    path,digest=from_descriptor(media,expected,observe,inventory,pin,dest,budget,reserve)
    check(path==dest/"pending.ext4" and re.fullmatch("[0-9a-f]{64}",digest))
    with (dest/"transport.sha256").open("xb") as record:
        record.write((digest+"  pending.ext4\n").encode())
        record.flush()
        os.fsync(record.fileno())


def main(mode, manifest_pin, plan_pin=None):
    check(mode in ("inspect","place","confirm","audit","replica") and sys.platform=="darwin")
    check(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode)
    extra=()
    if mode=="replica":
        check(plan_pin and re.fullmatch("[0-9a-f]{64}",plan_pin))
        extra=(ROOT/"sparse_lab.py",ROOT/"direct_media.py")
    else:
        check(plan_pin is None)
    for file in (*extra,ROOT,ROOT/"guard",ROOT/"direct_mac.py",ROOT/"direct_transfer.py",Path(__file__)):
        s=file.lstat()
        check(s.st_uid==0 and not s.st_mode&0o022 and not stat.S_ISLNK(s.st_mode))
    uid=int(os.environ["SUDO_UID"])
    check(uid>0)
    data=Path("placement.txt").read_bytes()
    check(hashlib.sha256(data).hexdigest()==manifest_pin)
    hardware,image,size=params(data)
    if mode!="inspect":
        check(int(image,16)>0 and int(hardware,16)>0)
    initial=mode in ("inspect","place")
    label=private_label(uid)
    check(label!=hashlib.sha256(b"").hexdigest())
    name=locate(size,initial,label)
    with open("identity.pin","rb",buffering=0) as pin:
        st=os.fstat(pin.fileno())
        check(stat.S_ISREG(st.st_mode) and st.st_uid==uid and st.st_size<=512)
        check(hashlib.sha256(pin.read()).hexdigest()==hardware)
        pin.seek(0)
        proc=subprocess.Popen([str(ROOT/"guard"),"observe","/dev/"+name],
                stdin=pin,stdout=subprocess.PIPE,bufsize=0,user=uid,
                group=int(os.environ["SUDO_GID"]),extra_groups=[],
                env={"PATH":"/usr/bin:/bin"},start_new_session=True)
    try:
        check(response(proc)==b"REGISTERED")
        proc.send_signal(signal.SIGUSR1)
        check(response(proc)==b"CLAIMED")
        entry=pulse(proc)
        matched=locate(size,initial,label)==name
        check(matched)
        node="/dev/r"+name
        device=os.lstat(node)
        check(stat.S_ISCHR(device.st_mode))
        expected=Binding(hardware,entry,device.st_rdev,size,512,node)
        def observe():
            # LIVE is emitted only while the claim, whole USB identity and
            # mount-table exclusion hold. Re-enumerating during GPT writes
            # would reject the expected change of partition map.
            current=pulse(proc)
            same=current==entry
            check(same)
            return Observation(expected,matched and same,same,same,proc.poll() is None,matched)
        observe()
        if mode=="inspect":
            print("CLAIM-AND-PIN-PASS")
            return
        # No path for a device is accepted on the command line.
        if initial:
            check(Path("verified.txt").read_text().splitlines()[0]==image+"  combined.img")
            with os.fdopen(os.open("combined.img",os.O_RDONLY|os.O_NOFOLLOW),"rb",buffering=0) as source:
                check(stat.S_ISREG(os.fstat(source.fileno()).st_mode))
                check(os.fstat(source.fileno()).st_size==size)
                check(locate(size,True,label)==name)
                observe()
                with os.fdopen(os.open(node,os.O_RDWR|os.O_NOFOLLOW),"r+b",buffering=0) as media:
                    check(place(source,media,expected,observe,image,transfer)=="PROVISIONAL")
                print("PROVISIONAL",entry,flush=True)
        elif mode=="replica":
            with os.fdopen(os.open(node,os.O_RDONLY|os.O_NOFOLLOW),"rb",buffering=0) as media:
                take_replica(media,expected,observe,uid,int(os.environ["SUDO_GID"]),image,plan_pin)
            observe()
            print("TRANSPORT-MATCH-PENDING-AUTHENTICATION",flush=True)
        elif mode=="audit":
            with os.fdopen(os.open(node,os.O_RDONLY|os.O_NOFOLLOW),"rb",buffering=0) as media:
                audit(media,expected,observe,image)
            observe()
            print("AUDIT-MATCH",entry,flush=True)
        else:
            old=int(Path("previous.entry").read_text())
            original=Binding(hardware,old,expected.device_number,size,512,node)
            with os.fdopen(os.open(node,os.O_RDONLY|os.O_NOFOLLOW),"rb",buffering=0) as media:
                confirm(media,original,expected,observe,image)
            print("READBACK-PASS")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)


if __name__=="__main__":
    # Explicit mode and a separately retained pin. A claim never authorizes writing.
    check(len(sys.argv)==(4 if sys.argv[1:2]==["replica"] else 3) and sys.flags.isolated and sys.dont_write_bytecode)
    if sys.argv[1]=="place":
        check(sys.stdin.isatty() and sys.stdout.isatty())
        check(input("Confirm independently verified placement SHA-256: ")==sys.argv[2])
    main(*sys.argv[1:])
