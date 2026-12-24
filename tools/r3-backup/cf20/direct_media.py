"""Offline media composer. CLI permits only a fresh regular file in a private directory."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import uuid
import zlib

M = 1 << 20
ESP = 1024*M
START = M + ESP
TYPES = ("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "0FC63DAF-8483-4772-8E79-3D69D8477DE4")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def plan(size, sector):
    require(sector == 512 and size % sector == 0 and size < 2**63, "geometry")
    end = (size//512 - 33)//2048*M
    require(end >= START + 256*M, "store too small")
    return end


def tables(size, end):
    n = size//512
    disk = uuid.uuid4().bytes_le
    entries = bytearray(128*128)
    for index, (a,b) in enumerate(((M,START),(START,end))):
        struct.pack_into("<16s16sQQQ72s", entries, index*128,
                         uuid.UUID(TYPES[index]).bytes_le, uuid.uuid4().bytes_le,
                         a//512,b//512-1,0,("EFI" if not index else "Vault").encode("utf-16le"))

    def header(at, other, offset):
        h = bytearray(512)
        struct.pack_into("<8sIIIIQQQQ16sQIII",h,0,b"EFI PART",65536,92,0,0,
                         at,other,34,n-34,disk,offset,128,128,zlib.crc32(entries))
        struct.pack_into("<I",h,16,zlib.crc32(h[:92]))
        return h

    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII",mbr,446,0,b"\0\2\0",238,b"\xff"*3,1,min(n-1,0xffffffff))
    mbr[510:] = b"\x55\xaa"
    return (mbr + header(1,n-1,2) + entries).ljust(M,b"\0"), (
        entries + header(n-1,1,n-33)).rjust(size-end,b"\0")


def run(*args):
    return subprocess.run(args,check=True,stdout=subprocess.PIPE,
                          env=dict(os.environ,LC_ALL="C")).stdout


def authenticate(key, statement, source):
    for token, width in ((key,64),(statement,64),(source,40)):
        require(re.fullmatch("[a-f0-9]{%d}" % width,token),"invalid pin")
    for name in ("owner-statement.txt","owner-statement.sig","owner-public.pem","esp.bin"):
        require(stat.S_ISREG(os.lstat(name).st_mode),"regular inputs only")
    raw = Path("owner-statement.txt").read_bytes()
    require(hashlib.sha256(raw).hexdigest()==statement,"statement pin")
    der = run("openssl","pkey","-pubin","-in","owner-public.pem","-outform","DER")
    require(der.hex()=="302a300506032b6570032100"+key,"owner pin")
    require(os.stat("owner-statement.sig").st_size==64,"signature size")
    run("openssl","pkeyutl","-verify","-rawin","-pubin","-inkey","owner-public.pem",
        "-in","owner-statement.txt","-sigfile","owner-statement.sig")
    lines = raw.decode("ascii").splitlines()
    require(len(lines)==9 and lines[:2]==["purpose: cf20-acquisition-boot/v1","source: "+source],
            "wrong purpose or source")
    require(re.fullmatch(r"run: [0-9]+",lines[2]) and re.fullmatch("workflow: [a-f0-9]{40}",lines[3]),"provenance")
    names = ["acquisition.zip","statement.txt","provenance.txt","acquisition.img","esp.bin"]
    for line,name in zip(lines[4:],names):
        require(re.fullmatch("[a-f0-9]{64}  "+re.escape(name),line),"manifest format")
    require(os.stat("esp.bin").st_size==ESP and digest("esp.bin")==lines[-1][:64],"ESP mismatch")
    verify_source(lines,lines[-1][:64])
    return lines[-1][:64]


def digest(path):
    with open(path,"rb") as fp:
        h=hashlib.sha256()
        for block in iter(lambda:fp.read(4*M),b""):
            h.update(block)
        return h.hexdigest()


def prepare(length, budget):
    path="store.fs"
    with fresh(path) as fp:
        fp.truncate(length)
    run("mke2fs","-q","-t","ext4","-F","-b","4096","-m","0",
        "-O","^metadata_csum_seed,^orphan_file",
        "-E","nodiscard,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0",path)
    run("debugfs","-w","-R","set_inode_field / mode 040700",path)
    run("e2fsck","-fn",path)
    info = run("dumpe2fs","-h",path).decode()
    fields = dict((k,v.strip()) for k,v in (line.split(":",1) for line in info.splitlines() if ":" in line))
    profile = Path(__file__).with_name("ext4.profile").read_text().split()
    require(fields["Filesystem features"].split()==profile and fields["Filesystem state"]=="clean","profile")
    require(fields["Block size"]=="4096" and fields["Reserved block count"]=="0" and
            int(fields["Block count"])*4096==length==os.stat(path).st_size,"filesystem geometry")
    require(int(fields["Free blocks"])*4096>=budget,"preliminary capacity")
    inode=run("debugfs","-R","stat <2>",path).decode()
    require(re.search(r"Type:\s+directory\s+Mode:\s+0700",inode) and
            re.search(r"User:\s+0\s+Group:\s+0\b",inode),"owner/mode")
    return uuid.UUID(fields["Filesystem UUID"])


def stream(out, size, end, esp_hash, sparse=False):
    target=os.fstat(out.fileno())
    require(stat.S_ISREG(target.st_mode) and out.tell()==0 and not target.st_size,"fresh regular file only")
    require(end==plan(size,512),"invalid end")
    front,back=tables(size,end)
    total=0
    checksum=hashlib.sha256()

    def emit(data):
        nonlocal total
        if sparse and not data.strip(b"\x00"):
            out.seek(len(data),1)
        else:
            require(out.write(data)==len(data),"short write")
        checksum.update(data)
        total+=len(data)

    emit(front)
    for name,length in (("esp.bin",ESP),("store.fs",end-START)):
        h=hashlib.sha256()
        with open(name,"rb") as fp:
            require(os.fstat(fp.fileno()).st_size==length,"source size")
            for data in iter(lambda:fp.read(4*M),b""):
                emit(data)
                h.update(data)
        if name=="esp.bin":
            require(h.hexdigest()==esp_hash,"changed ESP")
    emit(back)
    require(total==size,"total length")
    out.flush()
    os.fsync(out.fileno())
    return checksum.hexdigest()


def regular_hash(path):
    require(stat.S_ISREG(os.lstat(path).st_mode),"regular file required")
    return digest(path)


def verify_source(lines, pin):
    for line in lines[4:-1]:
        require(regular_hash(line[66:])==line[:64],"signed component mismatch")
    with open("acquisition.img","rb") as fp:
        fp.seek(M)
        h=hashlib.sha256()
        for _ in range(256):
            chunk=fp.read(4*M)
            require(len(chunk)==4*M,"truncated acquisition image")
            h.update(chunk)
        require(h.hexdigest()==pin,"acquisition extent mismatch")


def fresh(name):
    require(name in ("store.fs","combined.img","verified.txt"),"unknown output")
    fd=os.open(name,os.O_EXCL|os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fp=os.fdopen(fd,"w+b")
    require(stat.S_ISREG(os.fstat(fd).st_mode),"regular output only")
    return fp


def verify_ranges(fp, size, end, pin, store_hash):
    require(fp.seek(0,2)==size,"wrong length")
    for pos,length,expected in ((M,ESP,pin),(START,end-START,store_hash)):
        fp.seek(pos)
        h=hashlib.sha256()
        while length:
            chunk=fp.read(min(4*M,length))
            require(chunk,"short extent")
            h.update(chunk)
            length-=len(chunk)
        require(h.hexdigest()==expected,"extent mismatch")


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--sparse",action="store_true")
    for name in ("size","sector","limit","reserve"):
        p.add_argument("--"+name,type=int,required=True)
    for name in ("key","statement","source"):
        p.add_argument("--"+name,required=True)
    args=p.parse_args()
    os.umask(0o077)
    cwd=os.stat(".")
    require(cwd.st_uid==os.getuid() and not cwd.st_mode&0o077,"private directory required")
    end=plan(args.size,args.sector)
    require(args.limit>16 and args.reserve>0,"budget in MiB")
    budget=(args.limit+args.reserve)*M
    require(budget<=end-START,"capacity")
    require(not os.path.lexists("combined.img"),"output exists")
    pin=authenticate(args.key,args.statement,args.source)
    fs=os.statvfs(".")
    # Estimate allocation for the default inode tables, journal and extent slack.
    need=(end-START)//32+ESP+512*M
    require(fs.f_bavail*fs.f_frsize >= need+(need if args.sparse else args.size),"scratch capacity")
    store=prepare(end-START,budget)
    store_hash=regular_hash("store.fs")
    with fresh("combined.img") as dst:
        expected=stream(dst,args.size,end,pin,args.sparse)
        verify_ranges(dst,args.size,end,pin,store_hash)
    require(digest("combined.img")==expected,"readback")
    with fresh("verified.txt") as record:
        record.write(f"{expected}  combined.img\n{store}\n".encode())
    print("DIRECT-IMAGE-READBACK-PASS")


if __name__=="__main__":
    main()
