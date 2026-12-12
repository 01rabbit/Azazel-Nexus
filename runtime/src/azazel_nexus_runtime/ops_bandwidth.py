"""Bandwidth limits an operator set for user roles, as `az-opsd` applies them.

ADR-0028 D6 d under the amended authority rule (D8): an operator names the
devices on the protected LAN, gives each a user role, and sets each role's
download and upload ceiling. This module keeps that configuration and puts it
on the network. It is standing configuration set by a person, like the
network roles: nothing here is set or changed by Nexus itself, nothing is
derived from an alert or any other record, and nothing stands in for Edge
when Edge is degraded or absent. Azazel-Edge remains the only authority that
restricts a source because of what it did.

What it changes, and with what
------------------------------
Only `br0`, the protected LAN's bridge, with `CAP_NET_ADMIN` and no root,
through `/usr/sbin/tc` with fixed argument vectors (one `tc -batch -` per
change, no shell):

- download (to a device): an htb root `a28:` on `br0`'s egress. Each limited
  device has its own class whose ceiling is its role's download ceiling,
  chosen by a `u32` filter on its current address. The node's own traffic
  to the LAN (the console, DNS, DHCP) goes to an unlimited class first, so
  the operator can always reach the console to undo a change.
- upload (from a device): an `ingress` qdisc on `br0` with one `u32` filter
  per limited device that polices its source address at its role's upload
  ceiling. Traffic to the node itself is passed first, unpoliced.

A ceiling applies to each device of the role, not to the role as a whole
(the field console prototype shared one download class per role). A device
nobody registered gets the default role, 利用者 (`user`) unless the operator
chooses another or none. Until an operator saves something in the console,
nothing is applied at all (the limits are a person's setting, D8); from then
on they apply at every boot.

Coexistence with the decoy (ADR-0029)
-------------------------------------
The decoy's shaper owns the upstream's egress root qdisc and refuses to
start on a root it did not make. This module never names the upstream
interface: upload is policed where it enters the node, on `br0`, before NAT,
where the source is still the device's own address, so no nftables mark and
no class under the decoy's htb is needed. Neither module can take over or
delete the other's qdisc.

On `br0` it is the same rule in the other direction: a root qdisc that is
not a kernel default and not its own `a28:` htb, or an ingress or clsact
qdisc it did not add during this boot, is someone else's configuration; it
is left alone and the console says the limits are not on (`qdisc_foreign`,
`ingress_foreign`).

Device identity
---------------
A device is recognised by the hardware address in dnsmasq's lease file, but
no hardware address leaves the function that reads that file: the device's
id is the first 16 hex digits of HMAC-SHA256 over the address with a random
key kept in the service's own 0600 state file (`BW_KEY`). The configuration
(`BW_CONFIG`), the ledger, the console and the journal see only that id,
the address the lease gives now and the host name the device announced.

Reconciliation
--------------
`tick` runs between requests. Every `BW_RECONCILE_S` seconds, and at once
after a change, it renders what the configuration and the current leases
ask for and, when that differs from what it last applied this boot or its
qdiscs are gone, applies it again and records that in the ledger as an
unattended `bw.set`. A failure is recorded once per distinct cause, not on
every tick, and a reason that is normal while the node comes up after a
boot (`BOOT_GRACE_S`) is only retried. `azazel-opsd.socket` wants the
service, so once operations are enabled `az-opsd` starts at boot and puts
the saved limits back without a console request.

IPv4 only: the filters match IPv4 addresses. IPv6 traffic to the LAN goes to
the default class; IPv6 uploads are not policed.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Sequence

from .ops_contract import (
    BW_DEFAULT_ROLES,
    BW_MAX_KBIT,
    BW_MIN_KBIT,
    BW_NOTES_JA,
    BW_RECONCILE_S,
    BW_ROLE_LABELS_JA,
    OPS_STATE_DIRECTORY,
)

__all__ = [
    "BW_APPLIED",
    "BW_CONFIG",
    "BW_KEY",
    "LAN",
    "LEASES",
    "ROLE_IDS",
    "Bandwidth",
    "BwHost",
    "BwInvalid",
    "Lease",
    "Plan",
    "initial_config",
    "parse_leases",
    "render",
    "validate_set_argument",
]

LAN = "br0"
TC = "/usr/sbin/tc"
IP = "/usr/sbin/ip"
#: dnsmasq's default lease file, which the gateway's dnsmasq writes.
LEASES = "/var/lib/misc/dnsmasq.leases"
BW_CONFIG = f"{OPS_STATE_DIRECTORY}/bandwidth.json"
BW_KEY = f"{OPS_STATE_DIRECTORY}/bandwidth.key"
BW_APPLIED = f"{OPS_STATE_DIRECTORY}/bandwidth-applied.json"
CONFIG_SCHEMA = "azazel-ops-bandwidth/v1"
APPLIED_SCHEMA = "azazel-ops-bandwidth-applied/v1"
ROLE_IDS = tuple(role for role, _, _ in BW_DEFAULT_ROLES)
#: The role of a device nobody registered, until the operator chooses
#: another or none (owner decision 2026-12-12: 利用者, not unlimited).
DEFAULT_ROLE = "user"
#: Reasons that are normal while the node is still coming up after a boot
#: (the bridge, its address or dnsmasq not there yet): not recorded as a
#: failure within this many seconds of boot, only retried.
BOOT_GRACE_S = 300
_BOOT_REASONS = frozenset({"lan_missing", "lan_no_address", "leases_unreadable"})
#: The htb root's handle (hex, "ADR 28"): what tells this module's root apart.
ROOT = "a28"
NAME_MAX = 32
HOST_MAX = 63
MAX_DEVICES = 64
COMMAND_TIMEOUT_S = 3.0
_LEASES_MAX_BYTES = 256 * 1024
#: A root qdisc the kernel or the distribution sets by default.
_DEFAULT_ROOT_KINDS = frozenset({"noqueue", "pfifo_fast", "fq_codel", "fq", "mq", "cake", "noop"})
_ID = re.compile(r"[0-9a-f]{16}", re.ASCII)
_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", re.ASCII)
_BOOT_ID = "/proc/sys/kernel/random/boot_id"
_ENV = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}


class BwInvalid(Exception):
    """Arguments of a shape this module does not accept. Nothing was done."""


# -- arguments -----------------------------------------------------------------


def _rate(value) -> int:
    if type(value) is not int or not (value == 0 or BW_MIN_KBIT <= value <= BW_MAX_KBIT):
        raise BwInvalid("rate")
    return value


def clean_name(value) -> str:
    """An operator's name for a device: printable, at most `NAME_MAX` characters."""
    if type(value) is not str:
        raise BwInvalid("name")
    value = value.strip()
    if len(value) > NAME_MAX or any(ord(c) < 32 or ord(c) == 127 or c in '<>"\\&' for c in value):
        raise BwInvalid("name")
    return value


def validate_set_argument(arguments: Mapping) -> dict:
    """`bw.set`'s arguments: exactly one of three shapes.

    - `{"enabled": bool}`: pause or resume every limit;
    - `{"roles": {role: {"down_kbit", "up_kbit"}}, "default_role"?: role|None}`
      or `{"default_role": role|None}`: ceilings, and the role of a device
      nobody registered (None: no limit);
    - `{"devices": {id: {"name", "role"} | None}}`: one device's name and
      role, or None to forget it.
    """
    keys = set(arguments)
    if keys == {"enabled"}:
        if type(arguments["enabled"]) is not bool:
            raise BwInvalid("enabled")
        return {"enabled": arguments["enabled"]}
    out: dict = {}
    if keys and keys <= {"roles", "default_role"}:
        if "roles" in arguments:
            roles = arguments["roles"]
            if not isinstance(roles, dict) or not 0 < len(roles) <= len(ROLE_IDS):
                raise BwInvalid("roles")
            out["roles"] = {}
            for role, ceilings in roles.items():
                if (role not in ROLE_IDS or not isinstance(ceilings, dict)
                        or set(ceilings) != {"down_kbit", "up_kbit"}):
                    raise BwInvalid("roles")
                out["roles"][role] = {"down_kbit": _rate(ceilings["down_kbit"]),
                                      "up_kbit": _rate(ceilings["up_kbit"])}
        if "default_role" in arguments:
            default = arguments["default_role"]
            if default is not None and default not in ROLE_IDS:
                raise BwInvalid("default_role")
            out["default_role"] = default
        return out
    if keys == {"devices"}:
        devices = arguments["devices"]
        if not isinstance(devices, dict) or len(devices) != 1:
            raise BwInvalid("devices")
        (device, value), = devices.items()
        if type(device) is not str or not _ID.fullmatch(device):
            raise BwInvalid("devices")
        if value is None:
            return {"devices": {device: None}}
        if (not isinstance(value, dict) or set(value) != {"name", "role"}
                or value["role"] not in ROLE_IDS):
            raise BwInvalid("devices")
        return {"devices": {device: {"name": clean_name(value["name"]), "role": value["role"]}}}
    raise BwInvalid("arguments")


def initial_config() -> dict:
    """Where a node starts: the default ceilings, no device, and a device nobody
    registered in the role `user` (owner decision 2026-12-12)."""
    return {"schema": CONFIG_SCHEMA, "enabled": True, "default_role": DEFAULT_ROLE, "devices": {},
            "roles": {role: {"down_kbit": down, "up_kbit": up}
                      for role, down, up in BW_DEFAULT_ROLES}}


def _valid_config(value) -> bool:
    if not isinstance(value, dict) or value.get("schema") != CONFIG_SCHEMA:
        return False
    try:
        if type(value.get("enabled")) is not bool:
            return False
        if value.get("default_role") is not None and value["default_role"] not in ROLE_IDS:
            return False
        roles, devices = value.get("roles"), value.get("devices")
        if not isinstance(roles, dict) or set(roles) != set(ROLE_IDS):
            return False
        for ceilings in roles.values():
            if not isinstance(ceilings, dict) or set(ceilings) != {"down_kbit", "up_kbit"}:
                return False
            _rate(ceilings["down_kbit"])
            _rate(ceilings["up_kbit"])
        if not isinstance(devices, dict) or len(devices) > MAX_DEVICES:
            return False
        for device, entry in devices.items():
            if (not _ID.fullmatch(device) or not isinstance(entry, dict)
                    or set(entry) != {"name", "role"} or entry["role"] not in ROLE_IDS
                    or clean_name(entry["name"]) != entry["name"]):
                return False
    except (BwInvalid, TypeError):
        return False
    return True


# -- leases ----------------------------------------------------------------------


@dataclass(frozen=True)
class Lease:
    address: str
    host: Optional[str]
    expiry: int


def _clean_host(value: str) -> Optional[str]:
    if value == "*" or not value:
        return None
    value = value[:HOST_MAX]
    if any(ord(c) < 33 or ord(c) == 127 or c in '<>"\\&' for c in value) or _MAC.fullmatch(value.lower()):
        return None
    return value


def parse_leases(text: str, key: bytes) -> dict[str, Lease]:
    """dnsmasq's lease lines -> `{device id: Lease}`. No hardware address is returned.

    A line is `expiry hwaddr address hostname client-id`. When two lines give
    one device, the later expiry wins (0 is dnsmasq's "never").
    """
    found: dict[str, Lease] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        mac = parts[1].lower()
        if not _MAC.fullmatch(mac):
            continue
        try:
            address = str(ipaddress.IPv4Address(parts[2]))
        except ValueError:
            continue
        expiry = int(parts[0])
        device = device_id(key, mac)
        rank = float("inf") if expiry == 0 else expiry
        old = found.get(device)
        if old is not None and (float("inf") if old.expiry == 0 else old.expiry) >= rank:
            continue
        found[device] = Lease(address, _clean_host(parts[3]), expiry)
        if len(found) >= MAX_DEVICES:
            break
    return found


def device_id(key: bytes, mac: str) -> str:
    return hmac.new(key, ("azazel-bw:" + mac.lower()).encode("ascii"), hashlib.sha256).hexdigest()[:16]


# -- the plan (pure) ---------------------------------------------------------------


def _kbit(value: int) -> str:
    return f"{value or BW_MAX_KBIT}kbit"


def _burst(kbit: int) -> int:
    """Bytes a policer lets through at once: 100 ms of the rate, at least 16 kB."""
    return max(16000, kbit * 1000 // 8 // 10)


@dataclass
class Plan:
    """What the configuration and the leases ask of `br0`. Pure data."""

    #: Each limited or unlimited registered device: (id, address, down, up).
    devices: list[tuple[str, str, int, int]] = field(default_factory=list)
    default_down: int = 0
    default_up: int = 0
    lan_ipv4: Optional[str] = None
    root: list[str] = field(default_factory=list)
    ingress: list[str] = field(default_factory=list)

    @property
    def shaping(self) -> bool:
        return bool(self.root)

    @property
    def policing(self) -> bool:
        return bool(self.ingress)

    @property
    def digest(self) -> str:
        document = {"root": self.root, "ingress": self.ingress}
        return hashlib.sha256(json.dumps(document, sort_keys=True).encode("utf-8")).hexdigest()

    def summary(self) -> dict:
        """For the ledger: counts and the digest, never an address."""
        return {"digest": self.digest,
                "devices_limited_down": sum(1 for d in self.devices if d[2]),
                "devices_limited_up": sum(1 for d in self.devices if d[3]),
                "default_down_kbit": self.default_down, "default_up_kbit": self.default_up}


def render(config: dict, leases: Mapping[str, Lease], lan_ipv4: Optional[str]) -> Plan:
    """The `tc -batch` lines for `br0` from the configuration and the leases.

    Pure. A lease outside the bridge's network is ignored. Nothing at all is
    rendered when the limits are paused or nothing is limited.
    """
    plan = Plan(lan_ipv4=lan_ipv4)
    if lan_ipv4 is None or not config["enabled"]:
        return plan
    lan = ipaddress.IPv4Interface(lan_ipv4)
    roles = config["roles"]
    default = config["default_role"]
    plan.default_down = roles[default]["down_kbit"] if default else 0
    plan.default_up = roles[default]["up_kbit"] if default else 0
    for device, lease in sorted(leases.items(), key=lambda item: ipaddress.IPv4Address(item[1].address)):
        address = ipaddress.IPv4Address(lease.address)
        if address not in lan.network or address == lan.ip:
            continue
        entry = config["devices"].get(device)
        role = entry["role"] if entry else default
        down = roles[role]["down_kbit"] if role else 0
        up = roles[role]["up_kbit"] if role else 0
        if (down, up) != (plan.default_down, plan.default_up):
            plan.devices.append((device, str(address), down, up))
    node = str(lan.ip)
    dev = f"dev {LAN}"
    if plan.default_down or any(d[2] for d in plan.devices):
        line = _kbit(0)
        default_rate = _kbit(plan.default_down)
        plan.root = [
            f"qdisc replace {dev} root handle {ROOT}: htb default 10",
            f"class replace {dev} parent {ROOT}: classid {ROOT}:1 htb rate {line} ceil {line}",
            f"class replace {dev} parent {ROOT}:1 classid {ROOT}:2 htb rate {line} ceil {line}",
            f"qdisc replace {dev} parent {ROOT}:2 handle 2: fq_codel",
            f"class replace {dev} parent {ROOT}:1 classid {ROOT}:10 htb rate {default_rate} ceil {default_rate}",
            f"qdisc replace {dev} parent {ROOT}:10 handle 10: fq_codel",
            f"filter add {dev} parent {ROOT}: protocol ip prio 1 u32 match ip src {node}/32 flowid {ROOT}:2",
        ]
        for index, (_, address, down, _) in enumerate(plan.devices):
            if not down:
                plan.root.append(f"filter add {dev} parent {ROOT}: protocol ip prio 2 u32 "
                                 f"match ip dst {address}/32 flowid {ROOT}:2")
                continue
            minor = f"{0x100 + index:x}"
            rate = _kbit(down)
            plan.root += [
                f"class replace {dev} parent {ROOT}:1 classid {ROOT}:{minor} htb rate {rate} ceil {rate}",
                f"qdisc replace {dev} parent {ROOT}:{minor} handle {minor}: fq_codel",
                f"filter add {dev} parent {ROOT}: protocol ip prio 2 u32 match ip dst {address}/32 "
                f"flowid {ROOT}:{minor}",
            ]
    if plan.default_up or any(d[3] for d in plan.devices):
        plan.ingress = [
            f"qdisc add {dev} handle ffff: ingress",
            f"filter add {dev} parent ffff: protocol ip prio 1 u32 match ip dst {node}/32 action gact pass",
        ]
        for _, address, _, up in plan.devices:
            if up:
                plan.ingress.append(
                    f"filter add {dev} parent ffff: protocol ip prio 2 u32 match ip src {address}/32 "
                    f"action police rate {_kbit(up)} burst {_burst(up)} drop")
            else:
                plan.ingress.append(f"filter add {dev} parent ffff: protocol ip prio 2 u32 "
                                    f"match ip src {address}/32 action gact pass")
        if plan.default_up:
            plan.ingress.append(
                f"filter add {dev} parent ffff: protocol ip prio 3 u32 match ip src 0.0.0.0/0 "
                f"action police rate {_kbit(plan.default_up)} burst {_burst(plan.default_up)} drop")
    return plan


# -- the host --------------------------------------------------------------------


def _run(argv: Sequence[str], stdin: Optional[str] = None) -> tuple[int, str]:
    """One fixed program, no shell, bounded time. Output is never logged."""
    try:
        done = subprocess.run(list(argv), input=stdin, capture_output=True, text=True,
                              timeout=COMMAND_TIMEOUT_S, check=False, env=_ENV,
                              stdin=None if stdin is not None else subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return 127, ""
    return done.returncode, done.stdout


def _read_bytes(path: str, limit: int) -> Optional[bytes]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        return os.read(fd, limit)
    except OSError:
        return None
    finally:
        os.close(fd)


@dataclass(frozen=True)
class Qdiscs:
    """What `tc qdisc show dev br0` says: the root's kind and handle, and whether
    an ingress or clsact qdisc is there."""

    root_kind: Optional[str]
    root_handle: Optional[str]
    ingress: bool

    @property
    def root_ours(self) -> bool:
        return self.root_kind == "htb" and self.root_handle == f"{ROOT}:"

    @property
    def root_free(self) -> bool:
        return self.root_kind is None or self.root_kind in _DEFAULT_ROOT_KINDS


def parse_qdiscs(text: str) -> Qdiscs:
    kind = handle = None
    ingress = False
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[0] != "qdisc":
            continue
        if "root" in fields[3:]:
            kind, handle = fields[1], fields[2]
        elif fields[1] in ("ingress", "clsact"):
            ingress = True
    return Qdiscs(kind, handle, ingress)


class BwHost:
    """`br0`, the leases and the boot id. Tests give their own paths and runner."""

    def __init__(self, *, leases_path: str = LEASES, boot_id_path: str = _BOOT_ID,
                 runner: Callable[..., tuple[int, str]] = _run):
        self.leases_path = leases_path
        self.boot_id_path = boot_id_path
        self.runner = runner

    def run(self, argv: Sequence[str], stdin: Optional[str] = None) -> tuple[int, str]:
        if argv[0] not in (TC, IP):
            raise ValueError("only tc and ip")
        return self.runner(list(argv), stdin)

    def boot_id(self) -> str:
        raw = _read_bytes(self.boot_id_path, 64)
        return raw.decode("ascii", errors="replace").strip() if raw else ""

    def leases_text(self) -> Optional[str]:
        raw = _read_bytes(self.leases_path, _LEASES_MAX_BYTES)
        if raw is None:
            return "" if not os.path.lexists(self.leases_path) else None
        return raw.decode("utf-8", errors="replace")

    def lan(self) -> tuple[bool, Optional[str]]:
        """`(ok, br0's first IPv4 address with prefix or None)`; not ok when `br0` is absent."""
        rc, out = self.run([IP, "-j", "-4", "address", "show", "dev", LAN])
        if rc != 0:
            return False, None
        try:
            rows = json.loads(out or "[]")
        except ValueError:
            return False, None
        for row in rows if isinstance(rows, list) else ():
            for info in (row.get("addr_info") or ()) if isinstance(row, dict) else ():
                if (isinstance(info, dict) and info.get("family") == "inet"
                        and type(info.get("local")) is str and type(info.get("prefixlen")) is int):
                    try:
                        return True, str(ipaddress.IPv4Interface(f"{info['local']}/{info['prefixlen']}"))
                    except ValueError:
                        continue
        return bool(rows), None

    def qdiscs(self) -> Optional[Qdiscs]:
        rc, out = self.run([TC, "qdisc", "show", "dev", LAN])
        return parse_qdiscs(out) if rc == 0 else None


def _foreign(plan: Plan, qdiscs: Qdiscs, ingress_ours: bool) -> Optional[str]:
    """Whose qdisc is in the way, if any: never taken over, never deleted."""
    if plan.shaping and not (qdiscs.root_ours or qdiscs.root_free):
        return "qdisc_foreign"
    if plan.policing and qdiscs.ingress and not ingress_ours:
        return "ingress_foreign"
    return None


def _effective(plan: Plan, reason: Optional[str]) -> Plan:
    """What is put on `br0`: nothing beside a foreign root (the limits are
    off, not half on), and download alone beside a foreign ingress qdisc."""
    if reason == "qdisc_foreign":
        return Plan(lan_ipv4=plan.lan_ipv4)
    if reason == "ingress_foreign":
        return Plan(devices=plan.devices, default_down=plan.default_down,
                    default_up=plan.default_up, lan_ipv4=plan.lan_ipv4, root=list(plan.root))
    return plan


# -- the verbs' work ---------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    code: str
    exit_status: str
    data: Optional[dict] = None
    record: Optional[dict] = None


def _write_private(path: str, payload: bytes) -> bool:
    directory = os.path.dirname(path)
    temporary = os.path.join(directory, "." + os.path.basename(path) + ".tmp")
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        return True
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        return False


class Bandwidth:
    """State, set and the reconciliation between requests."""

    def __init__(self, host: BwHost, *, config_path: str = BW_CONFIG, key_path: str = BW_KEY,
                 applied_path: str = BW_APPLIED, monotonic: Callable[[], float] = time.monotonic,
                 clock: Callable[[], float] = time.time):
        self.host = host
        self.config_path = config_path
        self.key_path = key_path
        self.applied_path = applied_path
        self.monotonic = monotonic
        self.clock = clock
        self._next = 0.0
        #: The last failure recorded, so that a lasting one is recorded once.
        self._last_failure: Optional[tuple[str, str]] = None

    # -- files -----------------------------------------------------------------

    def _key(self) -> Optional[bytes]:
        raw = _read_bytes(self.key_path, 64)
        if raw is not None and len(raw) == 32:
            return raw
        if raw is not None or os.path.lexists(self.key_path):
            return None
        key = secrets.token_bytes(32)
        try:
            fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError:
            return None
        with os.fdopen(fd, "wb") as handle:
            handle.write(key)
            handle.flush()
            os.fsync(handle.fileno())
        return key

    def _config(self):
        """`(configured, config)`, or None when the file is there and unreadable."""
        raw = _read_bytes(self.config_path, 1 << 20)
        if raw is None:
            return None if os.path.lexists(self.config_path) else (False, initial_config())
        try:
            value = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return (True, value) if _valid_config(value) else None

    def _applied(self) -> dict:
        raw = _read_bytes(self.applied_path, 4096)
        try:
            value = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            value = {}
        if (not isinstance(value, dict) or value.get("schema") != APPLIED_SCHEMA
                or value.get("boot_id") != self.host.boot_id()):
            return {}
        return value

    def _leases(self, key: bytes) -> Optional[dict[str, Lease]]:
        text = self.host.leases_text()
        return None if text is None else parse_leases(text, key)

    # -- applying --------------------------------------------------------------

    def _reconcile(self, config: dict, leases: Optional[dict], *, force: bool) -> dict:
        """Put `config` on `br0`. Returns the outcome: status, reason, digest, changed."""
        ok, lan_ipv4 = self.host.lan()
        if not ok:
            return {"status": "refused", "reason": "lan_missing", "changed": False}
        if config["enabled"] and lan_ipv4 is None:
            return {"status": "refused", "reason": "lan_no_address", "changed": False}
        if leases is None and config["enabled"]:
            return {"status": "refused", "reason": "leases_unreadable", "changed": False}
        leases = leases or {}
        qdiscs = self.host.qdiscs()
        if qdiscs is None:
            return {"status": "failed", "reason": "tools_unavailable", "changed": False}
        plan = render(config, leases, lan_ipv4)
        applied = self._applied()
        ingress_ours = applied.get("ingress") is True
        reason = _foreign(plan, qdiscs, ingress_ours)
        effective = _effective(plan, reason)
        summary = {**plan.summary(), "digest": effective.digest}
        status = ("applied" if effective.shaping or effective.policing
                  else "paused" if not config["enabled"] else "none")
        if reason == "ingress_foreign":
            status = "partial"
        elif reason is not None:
            status = "refused"
        in_place = (applied.get("digest") == effective.digest
                    and qdiscs.root_ours == effective.shaping
                    and (qdiscs.ingress and ingress_ours) == effective.policing)
        if in_place and not force:
            return {"status": status, "reason": reason, "changed": False, **summary}
        script: list[str] = []
        if qdiscs.root_ours:
            script.append(f"qdisc del dev {LAN} root")
        if qdiscs.ingress and ingress_ours:
            script.append(f"qdisc del dev {LAN} ingress")
        script += effective.root + effective.ingress
        rc = 0
        if script:
            rc, _ = self.host.run([TC, "-batch", "-"], "\n".join(script) + "\n")
        after = self.host.qdiscs() if script else qdiscs
        record = {"schema": APPLIED_SCHEMA, "boot_id": self.host.boot_id(),
                  "digest": effective.digest if rc == 0 else None,
                  "ingress": bool(effective.policing and after is not None and after.ingress)}
        _write_private(self.applied_path, (json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
        if rc != 0:
            return {"status": "failed", "reason": "tc_failed", "changed": True, **summary}
        return {"status": status, "reason": reason, "changed": bool(script), **summary}

    # -- verbs -----------------------------------------------------------------

    def state(self, arguments: dict) -> Result:
        key = self._key()
        loaded = self._config()
        if key is None or loaded is None:
            return Result("bw_unavailable", "failed")
        configured, config = loaded
        leases = self._leases(key)
        ok, lan_ipv4 = self.host.lan()
        qdiscs = self.host.qdiscs()
        applied = self._applied()
        devices = []
        for device in sorted(set(leases or {}) | set(config["devices"])):
            lease = (leases or {}).get(device)
            entry = config["devices"].get(device)
            devices.append({
                "id": device, "name": entry["name"] if entry else "",
                "registered": entry is not None,
                "role": entry["role"] if entry else config["default_role"],
                "address": lease.address if lease else None,
                "host": lease.host if lease else None,
                "present": lease is not None,
            })
        if not ok:
            reason = "lan_missing"
        elif config["enabled"] and lan_ipv4 is None:
            reason = "lan_no_address"
        elif leases is None:
            reason = "leases_unreadable"
        elif qdiscs is None:
            reason = "tools_unavailable"
        else:
            reason = None
        # Nothing is applied before an operator saves a setting (D8).
        plan = render(config, leases or {}, lan_ipv4) if ok and configured else Plan()
        if reason is None:
            reason = _foreign(plan, qdiscs, applied.get("ingress") is True)
        effective = _effective(plan, reason)
        in_force = (reason in (None, "ingress_foreign")
                    and applied.get("digest") == effective.digest
                    and bool(effective.shaping or effective.policing))
        return Result("bw_state_read", "ok", {
            "configured": configured, "enabled": config["enabled"],
            "default_role": config["default_role"],
            "roles": [{"id": role, **config["roles"][role]} for role in ROLE_IDS],
            "devices": devices,
            "in_force": in_force,
            "upload_in_force": in_force and effective.policing,
            "reason": reason,
            "limits": bool(plan.shaping or plan.policing),
            "min_kbit": BW_MIN_KBIT, "max_kbit": BW_MAX_KBIT,
            "reconcile_seconds": BW_RECONCILE_S,
        })

    def set(self, arguments: dict) -> Result:
        key = self._key()
        loaded = self._config()
        if key is None or loaded is None:
            return Result("bw_unavailable", "refused")
        _, config = loaded
        config = json.loads(json.dumps(config))
        leases = self._leases(key)
        if "enabled" in arguments:
            config["enabled"] = arguments["enabled"]
        for role, ceilings in arguments.get("roles", {}).items():
            config["roles"][role] = dict(ceilings)
        if "default_role" in arguments:
            config["default_role"] = arguments["default_role"]
        for device, entry in arguments.get("devices", {}).items():
            if entry is None:
                if device not in config["devices"]:
                    return Result("bw_device_unknown", "refused")
                del config["devices"][device]
            else:
                if device not in config["devices"] and device not in (leases or {}):
                    return Result("bw_device_unknown", "refused")
                if device not in config["devices"] and len(config["devices"]) >= MAX_DEVICES:
                    return Result("bw_device_unknown", "refused")
                config["devices"][device] = dict(entry)
        if not _write_private(self.config_path,
                              (json.dumps(config, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")):
            return Result("bw_unavailable", "refused")
        outcome = self._reconcile(config, leases, force=True)
        self._next = self.monotonic() + BW_RECONCILE_S
        self._last_failure = None
        record = {key_: outcome.get(key_) for key_ in (
            "status", "reason", "digest", "devices_limited_down", "devices_limited_up",
            "default_down_kbit", "default_up_kbit")}
        if outcome["status"] == "partial":
            return Result("bw_saved_partly", "ok",
                          {"status": "partial", "reason": outcome["reason"]}, record)
        if outcome["status"] in ("applied", "none", "paused"):
            code = ("bw_paused" if arguments.get("enabled") is False
                    else "bw_resumed" if arguments.get("enabled") is True else "bw_saved")
            return Result(code, "ok", {"status": outcome["status"]}, record)
        return Result("bw_saved_not_applied", "failed",
                      {"status": outcome["status"], "reason": outcome["reason"]}, record)

    # -- between requests ------------------------------------------------------

    def tick(self, unattended: Callable[[str, dict, Callable[[], object]], None]) -> None:
        """Every `BW_RECONCILE_S`: follow the leases, and put back what is gone.

        Records only a change (an unattended `bw.set` with `reason:
        reconcile`) or a new kind of failure; a check that finds everything in
        place writes nothing.
        """
        now = self.monotonic()
        if now < self._next:
            return
        self._next = now + BW_RECONCILE_S
        key = self._key()
        loaded = self._config()
        if key is None or loaded is None:
            self._failed(unattended, "bw_unavailable", {"reason": None})
            return
        configured, config = loaded
        if not configured:
            return  # nothing was ever saved: nothing to apply or remove
        outcome = self._reconcile(config, self._leases(key), force=False)
        record = {key_: outcome.get(key_) for key_ in (
            "status", "reason", "digest", "devices_limited_down", "devices_limited_up",
            "default_down_kbit", "default_up_kbit")}
        if outcome["status"] in ("applied", "none", "paused", "partial"):
            self._last_failure = None
            if outcome["changed"]:
                unattended("bw.set", {"reason": "reconcile"},
                           lambda: Result("bw_reapplied", "ok", record=record))
            return
        if outcome.get("reason") in _BOOT_REASONS and self.monotonic() < BOOT_GRACE_S:
            return  # the bridge or dnsmasq is still coming up: retried, not recorded
        self._failed(unattended, "bw_reapply_failed", record)

    def _failed(self, unattended, code: str, record: dict) -> None:
        cause = (code, str(record.get("reason")))
        if cause == self._last_failure:
            return
        self._last_failure = cause
        unattended("bw.set", {"reason": "reconcile"}, lambda: Result(code, "failed", record=record))


def reason_sentence(code: Optional[str]) -> Optional[str]:
    return None if code is None else BW_NOTES_JA.get(code)


def role_label(role: Optional[str]) -> str:
    return BW_ROLE_LABELS_JA.get(role, "制限なし") if role else "制限なし"
