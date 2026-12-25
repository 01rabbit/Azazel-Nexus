"""Mac whole-media adapter, no CLI, no device discovery, no open or mount actions.

The privileged operator must retain an exclusive claim and deliver a pre-opened
raw descriptor. A handoff without a live monitor is invalid. Never infer
authorization from the presence of a device.
"""
from dataclasses import dataclass
import fcntl
import hashlib
import io
import os
import re
import stat
import struct
import sys


def check(value):
    if not value:
        raise ValueError("media handoff refused")


@dataclass(frozen=True)
class Binding:
    # Nonpublic host inventory. Hardware identity must survive renumbering.
    hardware: str
    registry_entry: int
    device_number: int
    length: int
    sector: int
    node: str


@dataclass(frozen=True)
class Observation:
    binding: Binding
    external_usb_whole: bool
    exclusive: bool
    unmounted: bool
    guard_healthy: bool
    unique: bool


def safe(expected, observed):
    return (isinstance(observed, Observation) and observed.binding == expected
            and all(flag is True for flag in (observed.external_usb_whole,
                    observed.exclusive, observed.unmounted, observed.guard_healthy, observed.unique)))


def validate(binding):
    check(isinstance(binding, Binding))
    check(re.fullmatch(r"/dev/rdisk[1-9][0-9]*", binding.node))
    check(re.fullmatch("[0-9a-f]{64}",binding.hardware) and int(binding.hardware,16))
    check(binding.registry_entry > 0 and binding.device_number > 0)
    check(binding.sector == 512 and binding.length > 0 and binding.length % 512 == 0)


def geometry(descriptor):
    # XNU bsd/sys/disk.h, DKIOCGETBLOCKSIZE and DKIOCGETBLOCKCOUNT.
    sector, = struct.unpack("=I", fcntl.ioctl(descriptor,0x40046418,bytes(4)))
    blocks, = struct.unpack("=Q", fcntl.ioctl(descriptor,0x40086419,bytes(8)))
    return sector, blocks*sector


def bind(fp, expected, observe, writable):
    check(sys.platform=="darwin")
    validate(expected)
    check(isinstance(fp,io.FileIO))
    fd=fp.fileno()
    check(fcntl.fcntl(fd,fcntl.F_GETFL) & os.O_ACCMODE == (os.O_RDWR if writable else os.O_RDONLY))
    revoked = False
    def live():
        nonlocal revoked
        if revoked:
            return False
        revoked = True
        current=os.lstat(expected.node)
        st=os.fstat(fd)
        if (stat.S_ISCHR(st.st_mode) and os.path.samestat(current,st)
                and st.st_rdev==expected.device_number and safe(expected,observe())):
            revoked = False
        return not revoked
    check(live())
    check(geometry(fd)==(expected.sector, expected.length))
    check(fcntl.fcntl(fd,48,1)==0)  # F_NOCACHE
    return live


def place(source, fp, expected, observe, pin, transfer):
    """Only for an owner-approved session. Never opens a destination."""
    check(stat.S_ISREG(os.fstat(source.fileno()).st_mode))
    check(re.fullmatch("[a-f0-9]{64}",pin))
    live=bind(fp,expected,observe,True)
    transfer(source,fp,expected.length,pin,live,raw=True)
    check(live())
    return "PROVISIONAL"
    # Still provisional. Require independent new read-only session.


def confirm(fp, original, rebound, observe, pin):
    validate(original)
    check((original.hardware,original.length,original.sector)==
          (rebound.hardware,rebound.length,rebound.sector))
    check(original.registry_entry != rebound.registry_entry)
    audit(fp,rebound,observe,pin)


def audit(fp,rebound,observe,pin):
    """Read existing media only. No evidence of a prior successful flush."""
    check(re.fullmatch("[a-f0-9]{64}",pin))
    live=bind(fp,rebound,observe,False)
    fp.seek(0)
    result=hashlib.sha256()
    left=rebound.length
    while left:
        check(live())
        n=min(4<<20,left)
        data=fp.read(n)
        check(len(data)==n)
        result.update(data)
        left-=n
    check(live() and result.hexdigest()==pin)
