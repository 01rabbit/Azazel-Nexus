"""`az-decoy-evidence`: Edge's decoy separation evidence, only while it holds.

Edge refuses to redirect without a fresh separation record from this boot
(the redirect policy's `decoy_separation_evidence_path`, at most ten
minutes old). Every minute this writes `decoy_contract.EVIDENCE_FILE` only
after it has seen, at that moment:

- the shaping unit's WAN file (it exists only while that unit runs, and
  only in this boot: it is under `/run`);
- at least one process of the decoy account, and each such process in a
  network namespace that holds the loopback interface and nothing else,
  while the host's namespace (that of pid 1) holds the WAN interface;
- the host's TCP table (pid 1's) listening on every decoy port.

Between publications, a withdrawal-only sample checks that the previously
observed process set still has the same uid and private network, the same WAN
description is present, and listeners remain. New processes are inventoried
by the next complete check. Neither a PID nor a listener proves identity.
Otherwise it removes the file, so Edge refuses (fails closed).

The narrowest read the check needs (D4): world-readable procfs only --
`/proc/<pid>/status` to find the decoy's processes by uid,
`/proc/<pid>/net/dev` for the interfaces of that process's namespace and of
the host's, and `/proc/1/net/tcp`, `/proc/1/net/tcp6` for the listeners. It
runs as `azdecoyproof` with no capability, no supplementary group, `AF_UNIX`
only and `PrivateNetwork=yes`, and contacts nothing: the decoy's ports are
checked in the listener table, not by connecting (the prototype connected;
this unit has no internet address family, so it cannot).

This boot's id is read from `/proc/sys/kernel/random/boot_id` with a count
of 64 bytes, never with the large limit of the tables above: a sysctl read
makes the kernel allocate a buffer of the requested size, and a read of
several MiB fails with `ENOMEM` (it did on the pilot, so the evidence was
never written). An id that cannot be read, or is not a canonical UUID, is
the fixed reason `boot_id_unreadable`, not `write_failed`.
"""

from __future__ import annotations

import ipaddress
import json
import os
import pwd
import signal
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Iterable, Optional

from azazel_nexus.boot_id import is_boot_id

from . import decoy_contract as contract

__all__ = [
    "PERIOD_SECONDS", "interfaces", "listening_ports", "processes_of",
    "Observation", "observe", "evidence_record", "refresh", "main",
]

PERIOD_SECONDS = 60
_LISTEN = "0A"
_PROC = Path("/proc")
_READ_LIMIT = 4 * 1024 * 1024
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
#: 36 characters and a newline, with room to spare. Kept small: see the
#: module docstring.
_BOOT_ID_READ = 64


def _read(path: Path) -> str:
    with open(path, "rb") as stream:
        data = stream.read(_READ_LIMIT + 1)
    if len(data) > _READ_LIMIT:
        raise OSError("too large")
    return data.decode("ascii", "replace")


def interfaces(net_dev: str) -> set[str]:
    """Interface names in a `/proc/.../net/dev` table."""

    names = set()
    for line in net_dev.splitlines()[2:]:
        name, separator, _ = line.partition(":")
        if separator:
            names.add(name.strip())
    return names


def _eligible_bind(raw: str, wan_ipv4: Optional[str]) -> bool:
    """Decode Linux procfs native-endian 32-bit words, including mapped IPv4."""
    if len(raw) not in (8, 32) or any(c not in "0123456789abcdefABCDEF" for c in raw):
        return False
    try:
        packed = b"".join(int(raw[i:i + 8], 16).to_bytes(4, sys.byteorder)
                          for i in range(0, len(raw), 8))
        address = ipaddress.ip_address(packed)
    except (ValueError, OverflowError):
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_loopback or address.is_multicast:
        return False
    return address.is_unspecified or (wan_ipv4 is not None and str(address) == wan_ipv4)


def _web_only(tables, wan_ipv4):
    # A stale listener is disqualifying even on loopback or another address.
    for table in tables:
        for row in table.splitlines()[1:]:
            fields = row.split()
            if len(fields) >= 4 and fields[3] == _LISTEN:
                try:
                    if int(fields[1].rpartition(":")[2], 16) == contract.SSH_PORT:
                        return False
                except ValueError:
                    return False
    return contract.HTTP_PORT in listening_ports(*tables, wan_ipv4=wan_ipv4)


def listening_ports(*tables: str, wan_ipv4: Optional[str] = None) -> set[int]:
    """Non-loopback LISTEN candidates. Edge must still check the WAN binding."""

    ports = set()
    for table in tables:
        for line in table.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 4 or fields[3] != _LISTEN:
                continue
            raw, _, port = fields[1].rpartition(":")
            if not _eligible_bind(raw, wan_ipv4):
                continue
            try:
                ports.add(int(port, 16))
            except ValueError:
                continue
    return ports


def processes_of(uid: int, proc: Path = _PROC) -> list[int]:
    """The pids whose real uid is `uid`."""

    found = []
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        try:
            status = _read(proc / name / "status")
        except OSError:
            continue
        for line in status.splitlines():
            if line.startswith("Uid:"):
                fields = line.split()
                if len(fields) > 1 and fields[1] == str(uid):
                    found.append(int(name))
                break
    return sorted(found)


class Observation:
    """What one check saw, or the fixed reason it does not hold."""

    def __init__(self, holds: bool, reason: str, wan: Optional[dict] = None):
        self.holds = holds
        self.reason = reason
        self.wan = wan
        self.processes = ()
        self.uid = None


def _process_present(root: Path, uid: int) -> bool:
    """Negative check only. Runnable or sleeping does not prove responsiveness."""
    lines = _read(root / "status").splitlines()
    owners = [line.split()[1:] for line in lines if line.startswith("Uid:")]
    states = [line.split()[1:2] for line in lines if line.startswith("State:")]
    # The decoy syncs contact records. Linux may report D during normal
    # storage I/O. Presence is not proof of progress, health or reachability.
    return owners == [[str(uid)] * 4] and states in ([["R"]], [["S"]], [["I"]], [["D"]])


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("ambiguous WAN field")
        result[key] = value
    return result


def _wan_description(path):
    value = json.loads(_read(path), object_pairs_hook=_unique_fields)
    if isinstance(value, dict) and "ipv4" in value:
        if type(value["ipv4"]) is not str:
            raise ValueError("invalid WAN address")
        addr = ipaddress.IPv4Address(value["ipv4"])
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            raise ValueError("invalid WAN address")
    # Reject non-finite JSON values, including numeric overflow.
    json.dumps(value, allow_nan=False)
    return value


def _same_description(left, right):
    # Python equality aliases booleans, integers and floats.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def observe(*, proc: Path = _PROC, wan_file: Path = Path(contract.WAN_FILE),
            decoy_uid: Optional[int] = None) -> Observation:
    try:
        wan = _wan_description(wan_file)
        interface = wan["interface"]
        if type(interface) is not str or not interface:
            raise ValueError
    except (OSError, ValueError, RecursionError, KeyError, TypeError):
        return Observation(False, "shape_not_ready")
    try:
        if decoy_uid is None:
            decoy_uid = pwd.getpwnam(contract.DECOY_ACCOUNT).pw_uid
        host = interfaces(_read(proc / "1" / "net" / "dev"))
        pids = processes_of(decoy_uid, proc)
        if not pids:
            return Observation(False, "decoy_not_running")
        for pid in pids:
            if not _process_present(proc / str(pid), decoy_uid):
                return Observation(False, "decoy_not_running")
            if interfaces(_read(proc / str(pid) / "net" / "dev")) != {"lo"}:
                return Observation(False, "decoy_not_separated")
        tables = []
        for name in ("tcp", "tcp6"):
            try:
                tables.append(_read(proc / "1" / "net" / name))
            except FileNotFoundError:
                continue
        web_only = _web_only(tables, wan.get("ipv4"))
    except (OSError, KeyError):
        return Observation(False, "unreadable")
    if interface not in host:
        return Observation(False, "wan_not_in_host_namespace")
    if not web_only:
        return Observation(False, "decoy_ports_not_listening")
    sample = Observation(True, "holds", wan)
    sample.processes = tuple(pids)
    sample.uid = decoy_uid
    return sample


def evidence_record(wan: dict, boot_id: str, now: float) -> dict:
    """Edge's `azazel-edge/decoy-separation/v1` record, as the prototype wrote it.

    `ingress_path_check` reports the host listener table on the WAN side,
    not a connection (see the module docstring).
    """

    ports = list(contract.DECOY_PORTS)
    return {
        "schema": contract.EVIDENCE_SCHEMA, "boot_id": boot_id, "observed_epoch": now,
        "separation": "network_namespace", "decoy_ports": ports,
        "ingress_interface": wan["interface"],
        "ingress_path_check": {"result": "reachable", "checked_epoch": now,
                               "via_interface": wan["interface"], "decoy_ports": ports},
    }


def _write(path: Path, record: dict) -> None:
    fd, temporary = tempfile.mkstemp(dir=str(path.parent), prefix=".separation.")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            json.dump(record, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def _withdraw(path: Path) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def refresh(*, out: Path = Path(contract.EVIDENCE_FILE), clock: Callable[[], float] = time.time,
            boot_id: Optional[Callable[[], Optional[str]]] = None, witness: Optional[list] = None,
            **observe_args) -> str:
    """One check; the evidence is written or withdrawn. The fixed reason."""

    if witness is not None:
        witness.clear()
    observation = observe(**observe_args)
    if not observation.holds:
        _withdraw(out)
        return observation.reason
    current_boot = (boot_id or _boot_id)()
    if not is_boot_id(current_boot):
        _withdraw(out)
        return "boot_id_unreadable"
    try:
        _write(out, evidence_record(observation.wan, current_boot, clock()))
    except OSError:
        _withdraw(out)
        return "write_failed"
    if witness is not None:
        witness.append(observation)
    return "holds"


def _boot_id(path: Path = _BOOT_ID_PATH, *, opener: Callable = open) -> Optional[str]:
    """This boot's id, or None if it cannot be read or is not a boot id.

    One bounded read of `_BOOT_ID_READ` bytes (see the module docstring).
    """

    try:
        with opener(path, "rb") as stream:
            raw = stream.read(_BOOT_ID_READ + 1)
    except OSError:
        return None
    if len(raw) > _BOOT_ID_READ:
        return None
    try:
        value = raw.decode("ascii").removesuffix("\n")
    except UnicodeDecodeError:
        return None
    return value if is_boot_id(value) else None


def _still_separated(sample, proc, wan_file):
    if not sample.processes or sample.uid is None or not _same_description(
            _wan_description(wan_file), sample.wan):
        return False
    if sample.wan["interface"] not in interfaces(_read(proc / "1" / "net" / "dev")):
        return False
    for pid in sample.processes:
        root = proc / str(pid)
        if not _process_present(root, sample.uid):
            return False
        if interfaces(_read(root / "net" / "dev")) != {"lo"}:
            return False
    return True


def _wait_for_refresh(sleep, stopping, *, published, proc=_PROC, out=None,
                      witness=None, wan_file=Path(contract.WAN_FILE)):
    """Revoke only. A listening port cannot prove separation or renew a lease."""
    remaining = PERIOD_SECONDS
    while remaining and not stopping:
        step = min(2, remaining)
        sleep(step)
        remaining -= step
        if stopping or not remaining:
            break
        if not published:
            continue
        try:
            tables = []
            for name in ("tcp", "tcp6"):
                try:
                    tables.append(_read(proc / "1" / "net" / name))
                except FileNotFoundError:
                    continue
            if (witness is not None
                    and _web_only(tables, witness.wan.get("ipv4"))
                    and _still_separated(witness, proc, wan_file)):
                continue
        except (OSError, ValueError, RecursionError, KeyError, TypeError):
            pass
        _withdraw(Path(contract.EVIDENCE_FILE) if out is None else out)
        print("az-decoy-evidence: intermediate_evidence_withdrawn", file=sys.stderr)
        published = False
    return published


def main(argv: Optional[list[str]] = None, *, rounds: Optional[Iterable[int]] = None,
         sleep: Callable[[float], None] = time.sleep) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv:
        print("usage: az-decoy-evidence", file=sys.stderr)
        return 2
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(1))
    last = None
    try:
        for _ in (rounds if rounds is not None else iter(int, 1)):
            if stopping:
                break
            witness = []
            reason = refresh(witness=witness)
            if reason != last:
                print(f"az-decoy-evidence: {reason}", file=sys.stderr)
                last = reason
            if stopping:
                break
            retained = _wait_for_refresh(sleep, stopping, published=reason == "holds",
                                         witness=witness[0] if witness else None)
            if reason == "holds" and not retained:
                last = None
    finally:
        _withdraw(Path(contract.EVIDENCE_FILE))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
