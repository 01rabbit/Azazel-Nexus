"""Sequential direct placement. Only the disposable file adapter is connected."""
import hashlib
import fcntl
import os
import stat
import sys

BLOCK = 4 << 20


def require(condition):
    if not condition:
        raise ValueError("placement stopped")


def digest(src):
    h = hashlib.sha256()
    src.seek(0)
    for chunk in iter(lambda: src.read(BLOCK), b""):
        h.update(chunk)
    return h.hexdigest()


def transfer(src, target, count, pinned, identity, *, raw=False):
    """Caller pins the approved image and holds exclusive custody until verification."""
    require(count > 0 and count % 512 == 0)
    if raw:
        require(sys.platform=="darwin" and stat.S_ISCHR(os.fstat(target.fileno()).st_mode))
    else:
        require(stat.S_ISREG(os.fstat(target.fileno()).st_mode))
    require(src.seek(0, 2) == count and (raw or target.seek(0, 2) == count))
    require(digest(src) == pinned)
    src.seek(0)
    target.seek(0)
    for offset in range(0, count, BLOCK):
        require(identity())
        n = min(count - offset, BLOCK)
        chunk = src.read(n)
        require(len(chunk) == n and target.write(chunk) == n)
    target.flush()
    os.fsync(target.fileno())
    if raw:
        # Darwin sys/disk.h DKIOCSYNCHRONIZE: _IOW('d',22,dk_synchronize_t).
        # Offset zero, full length, options and reserved bytes zero.
        import struct
        request=bytearray(struct.pack("=QQI4x",0,count,0))
        require(identity())
        require(fcntl.ioctl(target.fileno(),0x80186416,request,True)==0)
        require(identity())
        target.seek(0)
        h=hashlib.sha256()
        for offset in range(0,count,BLOCK):
            require(identity())
            n=min(count-offset,BLOCK)
            data=target.read(n)
            require(len(data)==n)
            h.update(data)
        require(identity() and h.hexdigest()==pinned)
    else:
        require(identity() and digest(target) == pinned and identity())


def lab():
    # Never take a caller-supplied device, name, fd, or disk number.
    require(len(sys.argv) == 1 and os.environ.get("GITHUB_ACTIONS") == "true")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    require(stat.S_ISREG(os.lstat("combined.img").st_mode))
    with open("combined.img","rb") as src, open("trial.disk","x+b") as target:
        st = os.fstat(target.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
        def same():
            return os.path.samestat(st, os.lstat("trial.disk"))
        count = os.fstat(src.fileno()).st_size
        pinned = open("verified.txt").readline().split()[0]
        # Existing media can have nonzero bytes even where the source has holes.
        target.truncate(count)
        for offset in (0, 65536, count - 65536, count - 1):
            target.seek(offset)
            target.write(b"X")
        target.flush()
        before = digest(target)
        require(before != pinned)
        for size, token, check in ((count-512,pinned,same),(count,"invalid",same),(count,pinned,lambda:False)):
            try:
                transfer(src,target,size,token,check)
            except ValueError:
                require(digest(target) == before)
            else:
                raise AssertionError("negative control")
        calls=iter((True,False))
        try:
            transfer(src,target,count,pinned,lambda:next(calls))
        except ValueError:
            require(target.tell()==BLOCK and digest(target)!=pinned)
        else:
            raise AssertionError("lost custody")
        transfer(src,target,count,pinned,same)
    with open("trial.disk","rb",buffering=0) as cold:
        if sys.platform=="darwin":
            # Darwin sys/fcntl.h: F_NOCACHE is 48.
            require(fcntl.fcntl(cold.fileno(),48,1)==0)
            print("MAC-NOCACHE-ENABLED")
        require(same() and digest(cold)==pinned)
    print("DIRECT-TRANSFER-PASS")


if __name__ == "__main__":
    lab()
