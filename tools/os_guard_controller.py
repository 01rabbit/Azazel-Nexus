"""Review-only OS controller. No daemon, installer, IPC or automatic activation."""

from dataclasses import dataclass
import hashlib
import ipaddress
import re
import subprocess
from threading import Lock
import time

from tools.os_management_boundary import render
from tools.os_web_boundary import render_web


_TABLE = "inet azazel_management_boundary"
_BATCH_NS = 250_000_000
_TTL_NS = 500_000_000


class Unsafe(RuntimeError):
    """Stop exposure. A failed transaction is not proof of withdrawal."""


def boottime():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


class Nft:
    """One OS owner in the current network namespace. No shell or input files."""

    @staticmethod
    def _run(args, data=""):
        try:
            return subprocess.run(
                ["/usr/sbin/nft", *args], input=data.encode("ascii"),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={"LC_ALL": "C"}, timeout=0.2, check=True,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            raise Unsafe("nft transaction or readback failed") from None

    def commit(self, batch):
        self._run(["-f", "-"], batch)

    def fingerprint(self):
        # Omit changing counters and set members, retain rules and definitions.
        return hashlib.sha256(self._run(
            ["-n", "-s", "-t", "list", "table", *_TABLE.split()]
        )).hexdigest()


@dataclass(frozen=True)
class Flow:
    ingress: str
    source: str
    original: str
    port: int
    local: str


@dataclass(frozen=True)
class Snapshot:
    """Supplied only by the independent OS verifier, never by an Edge request."""
    epoch: str
    serial: int
    observed_ns: int
    valid_until_ns: int
    topology_ok: bool
    listener_ok: bool
    observation_ok: bool
    owned_redirects: tuple[Flow, ...]
    approved_flows: tuple[Flow, ...]


def _element(flow, wan):
    if (type(flow) is not Flow or type(flow.ingress) is not str
            or flow.ingress not in wan or type(flow.port) is not int
            or flow.port not in (80, 8080)):
        raise Unsafe("invalid Web scope")
    addresses = []
    for value in (flow.source, flow.original, flow.local):
        if type(value) is not str or "%" in value:
            raise Unsafe("invalid address")
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            raise Unsafe("invalid address") from None
        if (str(addr) != value or addr.is_multicast or addr.is_unspecified
                or addr.is_loopback or getattr(addr, "ipv4_mapped", None) is not None):
            raise Unsafe("ambiguous address")
        addresses.append(addr)
    family = addresses[0].version
    if any(a.version != family for a in addresses):
        raise Unsafe("mixed address families")
    name = f"web{family}_{flow.ingress.encode('ascii').hex()}"
    key = f"{flow.source} . {flow.original} . {flow.port} . {flow.local}"
    return f"add element {_TABLE} {name} {{ {key} timeout 500ms }}\n"


def epoch_policy(wan, management, epoch):
    """Reference rendering for one independently approved deployment epoch."""
    if type(epoch) is not str or not re.fullmatch("[0-9a-f]{32}", epoch):
        raise Unsafe("bad epoch")
    policy = render_web(wan=wan, protected=("br0",), management=management)
    return policy.replace("    chain local_tcp {",
                          f"    chain epoch_{epoch} {{ }}\n    chain local_tcp {{")


class Guard:
    """Single writer. Each fresh snapshot replaces ALL leases, never appends."""

    def __init__(self, wan, management, epoch, verifier, *, backend=None, clock=boottime):
        self._hold = render(wan=wan, protected=("br0",))
        self._web = epoch_policy(wan, management, epoch)
        self._wan = wan
        self._epoch = epoch
        self._read = verifier
        self._nft = Nft() if backend is None else backend
        self._clock = clock
        self._lock = Lock()
        self._serial = -1
        self._state = "new"
        self._fingerprint = None
        # The empty, unhooked chain must still exist in the SAME transaction
        # as publication. An old epoch cannot repopulate a successor's sets.
        self._flush = f"flush chain {_TABLE} epoch_{epoch}\n" + "".join(
            f"flush set {_TABLE} web{family}_{name.encode('ascii').hex()}\n"
            for name in wan for family in (4, 6)
        )

    def _replace(self, rules):
        self._nft.commit(f"delete table {_TABLE}\n" + rules)

    def _stop(self):
        self._state = "stopped"
        # add is idempotent. Recover even if the reserved table disappeared.
        self._nft.commit(f"add table {_TABLE}\ndelete table {_TABLE}\n" + self._hold)
        if self._nft.fingerprint() != self._hold_hash:
            raise Unsafe("hold not confirmed")

    def deploy(self, *, hold_hash, web_hash, previous_hash=None):
        """Use reviewed stateless fingerprints from a separate reference namespace."""
        with self._lock:
            if self._state != "new":
                raise Unsafe("new verified epoch required")
            for digest in (hold_hash, web_hash):
                if type(digest) is not str or not re.fullmatch("[0-9a-f]{64}", digest):
                    raise Unsafe("invalid baseline")
            if hold_hash == web_hash:
                raise Unsafe("indistinguishable policies")
            self._state = "stopped"
            self._hold_hash = hold_hash
            if previous_hash is None:
                self._nft.commit(f"create table {_TABLE}\n" + self._hold)
            else:
                if (type(previous_hash) is not str or previous_hash != hold_hash
                        or self._nft.fingerprint() != previous_hash):
                    raise Unsafe("refuse takeover")
                self._replace(self._hold)
            if self._nft.fingerprint() != hold_hash:
                raise Unsafe("hold not confirmed")
            try:
                self._replace(self._web)
                if self._nft.fingerprint() != web_hash:
                    raise Unsafe("Web policy not confirmed")
            except Exception:
                self._stop()
                raise Unsafe("Web deployment refused") from None
            self._fingerprint = web_hash
            self._state = "active"

    def withdraw(self):
        """Barrier before redirect teardown. Do not proceed if this raises."""
        with self._lock:
            if self._state != "active":
                raise Unsafe("no active epoch")
            self._stop()

    def _plan(self, snap, now):
        if (type(snap) is not Snapshot or type(snap.epoch) is not str
                or snap.epoch != self._epoch
                or any(type(n) is not int for n in
                       (snap.serial, snap.observed_ns, snap.valid_until_ns))
                or snap.serial <= self._serial or not 0 <= snap.observed_ns <= now
                or now - snap.observed_ns > _BATCH_NS
                or snap.valid_until_ns - now <= _TTL_NS + _BATCH_NS
                or snap.topology_ok is not True or snap.listener_ok is not True
                or snap.observation_ok is not True):
            raise Unsafe("stale or unverified evidence")
        groups = []
        for flows in (snap.owned_redirects, snap.approved_flows):
            if type(flows) is not tuple or len(flows) > 256:
                raise Unsafe("invalid flow collection")
            elements = {_element(flow, self._wan) for flow in flows}
            if len(elements) != len(flows):
                raise Unsafe("duplicate flow")
            groups.append(elements)
        owned, approved = groups
        if not approved <= owned:
            raise Unsafe("unowned redirect")
        return self._flush + "".join(sorted(approved))

    def reconcile(self):
        with self._lock:
            if self._state != "active":
                raise Unsafe("no active epoch")
            try:
                if self._nft.fingerprint() != self._fingerprint:
                    raise Unsafe("policy drift")
                snap = self._read()
                start = self._clock()
                batch = self._plan(snap, start)
                self._nft.commit(batch)
                end = self._clock()
                if not start <= end < start + _BATCH_NS:
                    raise Unsafe("transaction over budget")
                self._serial = snap.serial
            except Exception:
                self._stop()
                raise Unsafe("lease update refused; epoch withdrawn") from None
