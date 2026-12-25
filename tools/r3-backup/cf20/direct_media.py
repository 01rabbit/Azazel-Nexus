"""Offline media composer. CLI permits only a fresh regular file in a private directory."""
import argparse
import shutil
import gzip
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
    # Keep incomplete ext4 block groups outside partition 2. Leave room
    # for the secondary GPT at the actual end of the device.
    group = 32768 * 4096
    end = START + ((size - 33*512 - START)//group)*group
    require(end >= START + 256*M, "store too small")
    return end


def tables(size, end, ids=None):
    n = size//512
    if ids is None:
        ids = [uuid.uuid4() for _ in range(3)]
    disk = ids[0].bytes_le
    entries = bytearray(128*128)
    for index, (a,b) in enumerate(((M,START),(START,end))):
        struct.pack_into("<16s16sQQQ72s", entries, index*128,
                         uuid.UUID(TYPES[index]).bytes_le, ids[index+1].bytes_le,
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


ENV={"LC_ALL":"C","PATH":"/usr/bin:/usr/sbin:/bin:/sbin","OPENSSL_CONF":"/dev/null"}
SSL="/usr/bin/openssl"

def run(tool,*args):
    exe=SSL if tool=="openssl" else "/usr/sbin/"+tool
    return subprocess.run([exe,*args],check=True,stdout=subprocess.PIPE,env=ENV).stdout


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
    run("mke2fs","-q","-t","ext4","-F","-b","4096","-m","0","-I","256","-i","16384",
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
    require(fields["Inode size"]=="256" and
            length//16384 <= int(fields["Inode count"])*2 and
            int(fields["Inode count"]) <= 2*(length//16384),"inode geometry")
    require("Journal inode" in fields and fields["Journal inode"]=="8","journal")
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
    require(name in ("store.fs","combined.img","verified.txt","empty.gz","store.txt"),"unknown output")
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


def export_store(size,sector,limit,reserve):
    require(os.uname().sysname=="Linux","Linux builder only")
    for tool in ("mke2fs","debugfs","dumpe2fs"):
        result=subprocess.run(["/usr/sbin/"+tool,"-V"],capture_output=True,env=ENV,check=True)
        require(re.search(rb"\b1\.47\.0\b",result.stdout+result.stderr),"e2fsprogs version")
    length=plan(size,sector)-START
    require(limit>16 and reserve>0 and (limit+reserve)*M<=length,"store budget")
    store=prepare(length,(limit+reserve)*M)
    with fresh("empty.gz") as raw, gzip.GzipFile(fileobj=raw,mode="wb",mtime=0) as packed:
        with open("store.fs","rb") as src:
            shutil.copyfileobj(src,packed,4*M)
    with fresh("store.txt") as fp:
        fp.write((f"cf20-empty-store/v1\n{size}\n{sector}\n{length}\n{limit}\n{reserve}\n{store}\n"
                  f"{digest('store.fs')}\n{digest('empty.gz')}\n"
                  f"{digest(Path(__file__).with_name('ext4.profile'))}\ne2fsprogs 1.47.0\n").encode())


def unpack(args,end):
    for f in ("store.txt","store.sig","store-public.pem","empty.gz"):
        require(stat.S_ISREG(os.lstat(f).st_mode),"store inputs")
    require(re.fullmatch("[a-f0-9]{64}",args.store_key) and
            regular_hash("store.txt")==args.store_pin,"store pins")
    key=run("openssl","pkey","-pubin","-in","store-public.pem","-outform","DER")
    require(key.hex()=="302a300506032b6570032100"+args.store_key,"store key")
    run("openssl","pkeyutl","-verify","-rawin","-pubin","-inkey","store-public.pem",
        "-in","store.txt","-sigfile","store.sig")
    lines=Path("store.txt").read_text("ascii").splitlines()
    length=end-START
    require(len(lines)==11 and lines[10]=="e2fsprogs 1.47.0" and lines[:6]==["cf20-empty-store/v1",str(args.size),
            str(args.sector),str(length),str(args.limit),str(args.reserve)],"store geometry")
    require(lines[9]==digest(Path(__file__).with_name("ext4.profile")) and
            lines[8]==digest("empty.gz"),"store profile or archive")
    store=uuid.UUID(lines[6])
    with fresh("store.fs") as dst, gzip.open("empty.gz","rb") as src:
        remaining=length
        while remaining:
            data=src.read(min(remaining,M))
            require(data,"short store")
            if data.strip(b"\0"):
                require(dst.write(data)==len(data),"short store write")
            else:
                dst.seek(len(data),1)
            remaining-=len(data)
        require(not src.read(1),"oversize store")
        dst.truncate(length)
        dst.seek(1024)
        sb=dst.read(1024)
        require(sb[56:58]==b"\x53\xef" and sb[104:120]==store.bytes and
                int.from_bytes(sb[88:90],"little")==256,"ext4 identity")
    require(digest("store.fs")==lines[7],"store digest")
    return store


def main():
    global SSL
    p=argparse.ArgumentParser()
    p.add_argument("--identity-pin",help="SHA256 of private USB inventory (not hardware data)")
    p.add_argument("--sparse",action="store_true")
    for name in ("size","sector","limit","reserve"):
        p.add_argument("--"+name,type=int,required=True)
    p.add_argument("--builder",action="store_true")
    p.add_argument("--openssl",default="/usr/bin/openssl")
    p.add_argument("--store-key")
    p.add_argument("--store-pin")
    for name in ("key","statement","source"):
        p.add_argument("--"+name)
    args=p.parse_args()
    os.umask(0o077)
    cwd=os.stat(".")
    require(cwd.st_uid==os.getuid() and not cwd.st_mode&0o077,"private directory required")
    end=plan(args.size,args.sector)
    require(args.limit>16 and args.reserve>0,"budget in MiB")
    budget=(args.limit+args.reserve)*M
    require(budget<=end-START,"capacity")
    require(not os.path.lexists("combined.img"),"output exists")
    if args.identity_pin is not None:
        require(not args.builder and re.fullmatch("[0-9a-f]{64}",args.identity_pin)
                and int(args.identity_pin,16) and not os.path.lexists("placement.txt"),"inventory")
    if args.builder:
        export_store(args.size,args.sector,args.limit,args.reserve)
        return
    require(all((args.key,args.statement,args.source,args.store_key,args.store_pin)),"pins required")
    require(args.openssl in ("/usr/bin/openssl","/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl"),"OpenSSL location")
    SSL=str(Path(args.openssl).resolve(strict=True))
    tool_hash=regular_hash(SSL)
    require(run("openssl","version").startswith(b"OpenSSL 3."),"OpenSSL 3 required")
    pin=authenticate(args.key,args.statement,args.source)
    fs=os.statvfs(".")
    # Estimate allocation for the default inode tables, journal and extent slack.
    need=(end-START)//32+ESP+512*M
    require(fs.f_bavail*fs.f_frsize >= need+(need if args.sparse else args.size),"scratch capacity")
    store=unpack(args,end)
    store_hash=regular_hash("store.fs")
    with fresh("combined.img") as dst:
        expected=stream(dst,args.size,end,pin,args.sparse)
        verify_ranges(dst,args.size,end,pin,store_hash)
    require(digest("combined.img")==expected,"readback")
    with fresh("verified.txt") as record:
        with open("combined.img","rb") as image:
            image.seek(512+56)
            disk_guid=uuid.UUID(bytes_le=image.read(16))
            ids=[]
            for offset in (1040,1168):
                image.seek(offset)
                ids.append(uuid.UUID(bytes_le=image.read(16)))
        require(regular_hash(SSL)==tool_hash,"changed openssl")
        record.write(f"{expected}  combined.img\n{disk_guid} {ids[0]} {ids[1]}\n{tool_hash}\n{store}\n".encode())
    if args.identity_pin:
        body=f"cf20-place/v1\n{args.identity_pin}\n{expected}\n{args.size}\n".encode("ascii")
        with open("placement.txt","xb") as manifest:
            manifest.write(body)
            manifest.flush()
            os.fsync(manifest.fileno())
        require(digest("placement.txt")==hashlib.sha256(body).hexdigest(),"placement record")
        print("PLACEMENT-RECORD-PASS")
    print("DIRECT-IMAGE-READBACK-PASS")


if __name__=="__main__":
    main()
