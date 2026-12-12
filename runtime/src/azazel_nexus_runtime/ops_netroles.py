"""Network role assignment, as `az-opsd` performs it (ADR-0028 D6 a).

The operator chooses a role for each physical network device -- external
(the uplink), internal (the protected LAN behind `br0`) or unused -- and the
console asks `az-opsd` for a plan, applies it, and keeps it (`confirm`) or
undoes it (`rollback`). An apply that is not confirmed within
`ops_contract.NET_ROLLBACK_S` is undone automatically, as the field console
prototype did (`tools/field_console/netroles.py` on
`proto/field-console-netroles`, 180 s).

What it changes, and with what
------------------------------
Only the running kernel state, with `CAP_NET_ADMIN` and no root:

- which wired devices are ports of `br0` (`ip link set dev X master br0`,
  `nomaster`, `up`), and
- Nexus's own two nftables tables, `inet azazel_nexus_roles` and
  `ip azazel_nexus_roles_nat` (`nft -f -`, one atomic transaction),
  rendered from a fixed template whose only inputs are the chosen uplink's
  name and `br0`'s own address.

Every command is a fixed program (`/usr/sbin/ip`, `/usr/sbin/nft`) with an
argument vector built from validated names; there is no shell. Edge's
tables -- its enforcement table (`inet azazel_edge`) and the tables its
Debian gateway procedure installs (`inet azazel_gateway`,
`ip azazel_gateway_nat`) -- and the retired decoy table (`inet azazel_decoy`)
are never named in a command, read or written (owner decision 2026-12-12).
`nft list tables` shows their names; that is all this module sees of them.

What Nexus-owned tables cannot do (nftables semantics)
------------------------------------------------------
Every base chain registered at a hook sees each packet, and a drop in any of
them is final; an accept only ends its own chain. So Nexus's tables can only
narrow what Edge's gateway tables allow, never widen it. When Edge's gateway
filter table is present and forwards only to the uplink it was set up for,
choosing another uplink here does not make traffic flow through the new one;
the plan warns about that (`edge_gateway_rules`) whenever that table exists.
Its masquerade does not conflict: the first NAT rule that matches applies.

What it does not do (needs root or more than `CAP_NET_ADMIN`; named for the
owner in the pull request, ADR-0028 D3): write anything under `/etc`
(systemd-networkd, NetworkManager, hostapd, nftables files), drive
NetworkManager, restart the gateway, access point or DNS units, or obtain an
address for a new uplink. So the uplink must already have an address, the
access point stays on the radio hostapd is configured for, and a confirmed
assignment lasts until the next boot, when the node's own configuration
applies again.

Nexus decides nothing here (CONTRIBUTING.md): the roles are exactly what the
operator chose, nothing is proposed from an alert or any other record, and
the rules are a fixed template, not a policy.

Rollback survives a restart
---------------------------
Before it changes anything, apply writes what it is about to undo (the
bridge ports it adds and removes, and the two tables' previous text) to
`NET_PENDING` under the service's own state directory, with this boot's id
and a deadline on the boot-wide monotonic clock. A restarted `az-opsd` reads
it back and still reverts at the deadline; after a reboot the kernel state
it would revert is gone, so it records that and forgets the file.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Callable, Mapping, Optional, Sequence

from .ops_contract import NET_NOTES_JA, NET_ROLLBACK_S, OPS_STATE_DIRECTORY

__all__ = [
    "BRIDGE",
    "EXTERNAL",
    "INTERNAL",
    "NET_PENDING",
    "NEXUS_TABLES",
    "Device",
    "Host",
    "NetRoles",
    "Plan",
    "Snapshot",
    "make_plan",
    "render_ruleset",
    "validate_roles_argument",
]

EXTERNAL, INTERNAL, UNUSED = "external", "internal", "unused"
ROLES = (EXTERNAL, INTERNAL, UNUSED)
ROLE_LABELS_JA = {EXTERNAL: "外部（上流）", INTERNAL: "内部", UNUSED: "使わない"}

BRIDGE = "br0"
IP = "/usr/sbin/ip"
NFT = "/usr/sbin/nft"
#: Nexus's own tables, the only ones this module names in a command.
NEXUS_TABLES = (("inet", "azazel_nexus_roles"), ("ip", "azazel_nexus_roles_nat"))
#: The table Edge's Debian gateway procedure installs, matched only against
#: the names `nft list tables` prints, to warn (see above).
_EDGE_GATEWAY_FILTER = ("inet", "azazel_gateway")
NET_PENDING = f"{OPS_STATE_DIRECTORY}/net-pending.json"
PENDING_SCHEMA = "azazel-ops-net-pending/v1"
#: A failed automatic revert is tried again after this many seconds.
RETRY_S = 30
#: Each command's limit. The UI's connection to az-opsd allows 8 s in all.
COMMAND_TIMEOUT_S = 2.0
MAX_DEVICES = 16

#: A Linux interface name (IFNAMSIZ 16 with the NUL): letters, digits and
#: `_ . -`, not starting with a punctuation mark. Safe inside an nft string.
_IFNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,14}", re.ASCII)
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_BOOT_ID = "/proc/sys/kernel/random/boot_id"
_SYS_NET = "/sys/class/net"
_PROC_ROUTE = "/proc/net/route"
_PROC_TCP = ("/proc/net/tcp", "/proc/net/tcp6")
_ENV = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}


class NetInvalid(Exception):
    """Arguments of a shape this module does not accept. Nothing was done."""


def validate_roles_argument(value) -> dict[str, str]:
    """`{"<interface>": "external"|"internal"|"unused", ...}`, bounded."""
    if not isinstance(value, dict) or not 0 < len(value) <= MAX_DEVICES:
        raise NetInvalid("roles")
    roles = {}
    for name, role in value.items():
        if (type(name) is not str or not _IFNAME.fullmatch(name) or name == BRIDGE
                or type(role) is not str or role not in ROLES):
            raise NetInvalid("roles")
        roles[name] = role
    return roles


def _note(code: str, interface: Optional[str] = None) -> dict:
    return {"code": code, "interface": interface, "message": NET_NOTES_JA[code]}


# -- what the host is ------------------------------------------------------------


@dataclass(frozen=True)
class Device:
    name: str
    wireless: bool
    usb: bool
    carrier: Optional[bool]
    operstate: str
    master: Optional[str]
    ipv4: tuple[str, ...]
    management: bool
    label: str = ""

    @property
    def kind(self) -> str:
        return ("usb" if self.usb else "builtin") + ("-wifi" if self.wireless else "-wired")

    def public(self) -> dict:
        return {"interface": self.name, "label": self.label, "kind": self.kind,
                "carrier": self.carrier, "operstate": self.operstate,
                "bridge_port": self.master == BRIDGE, "ipv4": list(self.ipv4),
                "management": self.management}


@dataclass(frozen=True)
class Snapshot:
    """Everything a plan is computed from. Pure data."""

    devices: tuple[Device, ...]
    #: `br0`'s first IPv4 address with its prefix, or None.
    bridge_ipv4: Optional[str]
    bridge_exists: bool
    #: The radio hostapd is configured for, or None.
    ap: Optional[str]
    #: Whether Edge's gateway filter table is loaded (from `nft list tables`).
    edge_gateway_rules: bool = False

    def current_roles(self) -> dict[str, str]:
        """What the running node does now, read back, not proposed."""
        roles = {}
        default = [d.name for d in self.devices if d.management and d.master != BRIDGE
                   and d.name != self.ap and d.ipv4]
        for device in self.devices:
            if device.master == BRIDGE or device.name == self.ap:
                roles[device.name] = INTERNAL
            elif default and device.name == default[0]:
                roles[device.name] = EXTERNAL
            else:
                roles[device.name] = UNUSED
        return roles


def _run(argv: Sequence[str], stdin: Optional[str] = None) -> tuple[int, str]:
    """One fixed program, no shell, bounded time. Output is never logged."""
    try:
        done = subprocess.run(list(argv), input=stdin, capture_output=True, text=True,
                              timeout=COMMAND_TIMEOUT_S, check=False, env=_ENV,
                              stdin=None if stdin is not None else subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return 127, ""
    return done.returncode, done.stdout


def _read_text(path: str, limit: int = 1 << 20) -> Optional[str]:
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return None


class Host:
    """The node's network, read and changed. Tests give their own paths and runner."""

    def __init__(self, *, sys_net: str = _SYS_NET, proc_route: str = _PROC_ROUTE,
                 proc_tcp: Sequence[str] = _PROC_TCP, boot_id_path: str = _BOOT_ID,
                 runner: Callable[..., tuple[int, str]] = _run,
                 ap_interface: Callable[[], Optional[str]] = lambda: None,
                 ap_status: Callable[[], Optional[dict]] = lambda: None):
        self.sys_net = sys_net
        self.proc_route = proc_route
        self.proc_tcp = tuple(proc_tcp)
        self.boot_id_path = boot_id_path
        self.runner = runner
        self.ap_interface = ap_interface
        self.ap_status = ap_status

    def run(self, argv: Sequence[str], stdin: Optional[str] = None) -> tuple[int, str]:
        if argv[0] not in (IP, NFT):
            raise ValueError("only ip and nft")
        return self.runner(list(argv), stdin)

    def boot_id(self) -> str:
        return (_read_text(self.boot_id_path, 64) or "").strip()

    # -- reads ----------------------------------------------------------------

    def _addresses(self) -> Optional[dict[str, list[str]]]:
        rc, out = self.run([IP, "-j", "-4", "address", "show"])
        if rc != 0:
            return None
        try:
            rows = json.loads(out or "[]")
        except ValueError:
            return None
        found: dict[str, list[str]] = {}
        for row in rows if isinstance(rows, list) else ():
            if not isinstance(row, dict) or type(row.get("ifname")) is not str:
                continue
            for info in row.get("addr_info") or ():
                if (isinstance(info, dict) and info.get("family") == "inet"
                        and type(info.get("local")) is str and type(info.get("prefixlen")) is int):
                    try:
                        address = ipaddress.IPv4Interface(f"{info['local']}/{info['prefixlen']}")
                    except ValueError:
                        continue
                    found.setdefault(row["ifname"], []).append(str(address))
        return found

    def _default_route(self) -> set[str]:
        found = set()
        for line in (_read_text(self.proc_route) or "").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 2 and cols[1] == "00000000" and _IFNAME.fullmatch(cols[0]):
                found.add(cols[0])
        return found

    def _ssh_peers(self) -> set[str]:
        """IPv4 peers of established connections to local port 22."""
        peers = set()
        for path in self.proc_tcp:
            for line in (_read_text(path) or "").splitlines()[1:]:
                cols = line.split()
                if len(cols) < 4 or cols[3] != "01" or not cols[1].endswith(":0016"):
                    continue
                address = cols[2].split(":")[0]
                try:
                    if len(address) == 8:
                        raw = bytes.fromhex(address)[::-1]
                    elif len(address) == 32 and address[:24] == "0000000000000000FFFF0000":
                        raw = bytes.fromhex(address[24:])[::-1]
                    else:
                        continue
                except ValueError:
                    continue
                peers.add(str(ipaddress.IPv4Address(raw)))
        return peers

    def _management(self) -> set[str]:
        found = self._default_route()
        for peer in sorted(self._ssh_peers())[:8]:
            rc, out = self.run([IP, "-j", "route", "get", peer])
            try:
                rows = json.loads(out) if rc == 0 else []
            except ValueError:
                rows = []
            for row in rows if isinstance(rows, list) else ():
                if isinstance(row, dict) and type(row.get("dev")) is str:
                    found.add(row["dev"])
        return found

    def _table_names(self) -> Optional[set[tuple[str, str]]]:
        rc, out = self.run([NFT, "list", "tables"])
        if rc != 0:
            return None
        return {tuple(line.split()[1:3]) for line in out.splitlines()
                if line.startswith("table ") and len(line.split()) == 3}

    def snapshot(self) -> Optional[Snapshot]:
        """The devices and the bridge now, or None when `ip` or `nft` cannot be read."""
        addresses = self._addresses()
        tables = self._table_names()
        if addresses is None or tables is None:
            return None
        management = self._management()
        try:
            names = sorted(os.listdir(self.sys_net))
        except OSError:
            names = []
        devices = []
        for name in names:
            entry = os.path.join(self.sys_net, name)
            if (not _IFNAME.fullmatch(name) or name == "lo" or name.startswith("br")
                    or not os.path.exists(os.path.join(entry, "device"))):
                continue
            resolved = os.path.realpath(entry) + "|" + os.path.realpath(os.path.join(entry, "device"))
            carrier = (_read_text(os.path.join(entry, "carrier"), 8) or "").strip()
            master = None
            if os.path.islink(os.path.join(entry, "master")):
                master = os.path.basename(os.path.realpath(os.path.join(entry, "master")))
            devices.append(Device(
                name=name,
                wireless=(os.path.isdir(os.path.join(entry, "wireless"))
                          or os.path.exists(os.path.join(entry, "phy80211"))),
                usb="/usb" in resolved,
                carrier=None if carrier not in ("0", "1") else carrier == "1",
                operstate=((_read_text(os.path.join(entry, "operstate"), 32) or "").strip()
                           or "unknown"),
                master=master, ipv4=tuple(addresses.get(name, ())),
                management=name in management))
            if len(devices) >= MAX_DEVICES:
                break
        bridge = addresses.get(BRIDGE) or []
        return Snapshot(devices=tuple(_labelled(devices)),
                        bridge_ipv4=bridge[0] if bridge else None,
                        bridge_exists=os.path.isdir(os.path.join(self.sys_net, BRIDGE)),
                        ap=self.ap_interface(),
                        edge_gateway_rules=_EDGE_GATEWAY_FILTER in tables)

    def tables(self) -> Optional[dict[str, Optional[str]]]:
        """The text of each of `NEXUS_TABLES` now (None when absent); None on failure."""
        present = self._table_names()
        if present is None:
            return None
        saved: dict[str, Optional[str]] = {}
        for family, name in NEXUS_TABLES:
            if (family, name) not in present:
                saved[f"{family} {name}"] = None
                continue
            rc, text = self.run([NFT, "list", "table", family, name])
            if rc != 0:
                return None
            saved[f"{family} {name}"] = text
        return saved


def _labelled(devices: list[Device]) -> list[Device]:
    base = {"builtin-wired": "本体 LAN", "usb-wired": "USB LAN",
            "builtin-wifi": "本体 Wi-Fi", "usb-wifi": "USB Wi-Fi"}
    out = []
    for device in devices:
        same = [d for d in devices if d.kind == device.kind]
        label = base[device.kind] if len(same) == 1 else (
            f"{base[device.kind]} {same.index(device) + 1}")
        out.append(replace(device, label=label))
    return out


_AP_STATES = ("read", "ap_not_configured", "ap_unreadable")


def ap_public(status: Optional[dict], snapshot: Snapshot) -> dict:
    """The access point as the console's card shows it (owner, 2026-12-12). Pure.

    The radio is named by its kind (built in or USB), never by its interface
    name, which can embed a hardware address; no address is passed on. The
    passphrase is not here: it is `ap.details`, recorded, on a press.
    """

    if not isinstance(status, dict) or status.get("state") not in _AP_STATES:
        return {"state": "ap_unreadable"}
    if status["state"] != "read":
        return {"state": status["state"]}
    device = next((d for d in snapshot.devices if d.name == status.get("interface")), None)
    radio = status.get("radio") if isinstance(status.get("radio"), dict) else None
    out = {"state": "read", "kind": device.kind if device and device.wireless else None,
           "ssid": status.get("ssid"), "security": status.get("security"),
           "broadcasting": None, "channel": None, "band": None, "width_mhz": None,
           "txpower_dbm": None, "stations": None}
    if radio is not None:
        out["broadcasting"] = radio.get("mode") == "ap" and radio.get("freq_mhz") is not None
        for key in ("channel", "band", "width_mhz", "txpower_dbm", "stations"):
            out[key] = radio.get(key)
    return out


# -- the plan (pure) ---------------------------------------------------------------


def render_ruleset(wan: str, bridge_ipv4: str) -> str:
    """Nexus's two tables for one uplink, from a fixed template.

    Loaded by `nft -f -` as one transaction: each table is declared (a no-op
    if present), deleted and declared again, so a reload replaces it and
    nothing else. Differences from the prototype: no accept for the retired
    decoy's relay ports (ADR-0012), and no accept for SSH or HTTP arriving
    on the uplink, which the gateway acceptance test requires refused
    (`docs/hil-runbooks/gateway-transit.md`).
    """
    if not _IFNAME.fullmatch(wan) or wan == BRIDGE:
        raise ValueError("uplink")
    lan = ipaddress.IPv4Interface(bridge_ipv4)
    address, network = lan.ip, lan.network
    w, b = f'"{wan}"', f'"{BRIDGE}"'
    (inet_family, inet_name), (nat_family, nat_name) = NEXUS_TABLES
    lines = ["# Azazel-Nexus network roles (ADR-0028). Written by az-opsd; not saved.",
             "# Nexus's own tables: they can only narrow what other tables allow.",
             f"# Uplink: {wan}. Protected LAN: {BRIDGE} {network}.", ""]
    for family, name in NEXUS_TABLES:
        lines += [f"table {family} {name}", f"delete table {family} {name}"]
    lines += [
        "",
        f"table {inet_family} {inet_name} {{",
        "\tchain input {",
        "\t\ttype filter hook input priority filter; policy drop;",
        '\t\tiifname "lo" accept',
        f"\t\tiifname {w} ct state established,related accept",
        f"\t\tiifname {b} ip daddr {address} tcp dport {{ 22, 53 }} accept",
        f"\t\tiifname {b} ip daddr {address} udp dport 53 accept",
        f"\t\tiifname {b} udp sport 68 udp dport 67 accept",
        f"\t\tiifname {b} ip daddr {address} icmp type echo-request accept",
        "\t}",
        "\tchain forward {",
        "\t\ttype filter hook forward priority filter; policy drop;",
        f"\t\tiifname {b} oifname {w} ct state new,established,related accept",
        f"\t\tiifname {w} oifname {b} ct state established,related accept",
        "\t}",
        "}",
        "",
        f"table {nat_family} {nat_name} {{",
        "\tchain postrouting {",
        "\t\ttype nat hook postrouting priority srcnat; policy accept;",
        f"\t\toifname {w} ip saddr {network} masquerade",
        "\t}",
        "}",
        "",
    ]
    return "\n".join(lines)


@dataclass
class Plan:
    roles: dict[str, str]
    snapshot: Snapshot
    errors: list[dict] = field(default_factory=list)
    warnings: list[dict] = field(default_factory=list)
    #: Bridge port changes, in order: `("remove"|"add", interface)`.
    ports: list[tuple[str, str]] = field(default_factory=list)
    ruleset: str = ""

    def steps(self) -> list[list[str]]:
        """The argument vectors apply runs, in order (`nft -f -` reads `ruleset`)."""
        argv = []
        for action, name in self.ports:
            if action == "remove":
                argv.append([IP, "link", "set", "dev", name, "nomaster"])
            else:
                argv.append([IP, "link", "set", "dev", name, "master", BRIDGE])
                argv.append([IP, "link", "set", "dev", name, "up"])
        if self.ruleset:
            argv.append([NFT, "-f", "-"])
        return argv

    @property
    def digest(self) -> str:
        """What the operator saw. Apply refuses when the node's plan is now another."""
        document = {"roles": sorted(self.roles.items()), "ports": self.ports,
                    "ruleset": self.ruleset,
                    "errors": [(e["code"], e["interface"]) for e in self.errors],
                    "warnings": [(w["code"], w["interface"]) for w in self.warnings],
                    "ap": self.snapshot.ap, "bridge": self.snapshot.bridge_ipv4,
                    "edge_gateway_rules": self.snapshot.edge_gateway_rules}
        return hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":"))
                              .encode("utf-8")).hexdigest()

    def public(self) -> dict:
        by_name = {d.name: d for d in self.snapshot.devices}
        return {
            "plan": self.digest,
            "roles": [{"interface": name, "label": by_name[name].label if name in by_name else "",
                       "role": role, "role_label": ROLE_LABELS_JA[role]}
                      for name, role in sorted(self.roles.items())],
            "errors": list(self.errors), "warnings": list(self.warnings),
            "steps": [" ".join(argv) for argv in self.steps()],
            "ruleset": self.ruleset,
            "rollback_seconds": NET_ROLLBACK_S,
        }


def make_plan(snapshot: Snapshot, roles: Mapping[str, str]) -> Plan:
    """Validate the operator's roles against the snapshot and say what would change.

    Pure: reads nothing, runs nothing. Errors block apply; warnings are shown.
    """
    plan = Plan(roles=dict(roles), snapshot=snapshot)
    errors, warnings = plan.errors, plan.warnings
    by_name = {d.name: d for d in snapshot.devices}
    for name, role in roles.items():
        if name not in by_name and role != UNUSED:
            errors.append(_note("unknown_interface", name))
    for device in snapshot.devices:
        if device.name not in roles:
            errors.append(_note("role_missing", device.name))
    if not snapshot.bridge_exists:
        errors.append(_note("bridge_missing", BRIDGE))
    elif snapshot.bridge_ipv4 is None:
        errors.append(_note("bridge_no_address", BRIDGE))
    external = [by_name[n] for n, r in roles.items() if r == EXTERNAL and n in by_name]
    internal = [by_name[n] for n, r in roles.items() if r == INTERNAL and n in by_name]
    if len([n for n, r in roles.items() if r == EXTERNAL]) != 1:
        errors.append(_note("external_count"))
    for device in internal:
        if device.wireless and device.name != snapshot.ap:
            errors.append(_note("ap_fixed", device.name))
    if snapshot.ap is not None and snapshot.ap in by_name and roles.get(snapshot.ap) != INTERNAL:
        errors.append(_note("ap_fixed", snapshot.ap))
    if len(external) == 1:
        wan = external[0]
        if wan.name == snapshot.ap:
            errors.append(_note("external_is_ap", wan.name))
        if not wan.ipv4:
            errors.append(_note("external_no_address", wan.name))
        if not wan.wireless and wan.carrier is False:
            warnings.append(_note("external_no_carrier", wan.name))
    for device in snapshot.devices:
        if device.management and roles.get(device.name) in (INTERNAL, UNUSED):
            warnings.append(_note("management_cut", device.name))
    if not [d for d in internal if not d.wireless]:
        warnings.append(_note("no_internal_wired"))
    if not [d for d in internal if d.wireless]:
        warnings.append(_note("no_internal_wifi"))
    if snapshot.edge_gateway_rules:
        warnings.append(_note("edge_gateway_rules"))
    if dict(roles) != snapshot.current_roles():
        warnings.append(_note("recommission_needed"))
    warnings.append(_note("until_reboot"))
    if errors:
        return plan
    wired_internal = {d.name for d in internal if not d.wireless}
    for device in snapshot.devices:
        if device.name == snapshot.ap:
            continue  # hostapd adds and removes its radio itself
        if device.master == BRIDGE and device.name not in wired_internal:
            plan.ports.append(("remove", device.name))
    for device in snapshot.devices:
        if device.name in wired_internal and device.master != BRIDGE:
            plan.ports.append(("add", device.name))
    plan.ruleset = render_ruleset(external[0].name, snapshot.bridge_ipv4)
    return plan


# -- pending state -----------------------------------------------------------------


def _sha256(text: Optional[str]) -> Optional[str]:
    return None if text is None else hashlib.sha256(text.encode("utf-8")).hexdigest()


def _iso(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z")


def _restore_script(saved: Mapping[str, Optional[str]]) -> Optional[str]:
    """The tables back as they were, or None when a saved text is not one of ours.

    A saved text was written by this service into its own 0600 file; it is
    still checked to declare exactly its own table and to include nothing.
    """
    lines = []
    for family, name in NEXUS_TABLES:
        lines += [f"table {family} {name}", f"delete table {family} {name}"]
    for family, name in NEXUS_TABLES:
        text = saved.get(f"{family} {name}")
        if text is None:
            continue
        if type(text) is not str or re.search(r"^\s*include\b", text, re.M):
            return None
        declared = re.findall(r"^\s*table\s+(\S+)\s+(\S+)", text, re.M)
        if declared != [(family, name)]:
            return None
        lines.append(text.rstrip("\n"))
    return "\n".join(lines) + "\n"


def _valid_pending(value) -> bool:
    if not isinstance(value, dict) or value.get("schema") != PENDING_SCHEMA:
        return False
    tables = value.get("tables_before")
    return (type(value.get("request_id")) is str and type(value.get("boot_id")) is str
            and type(value.get("deadline_monotonic")) in (int, float)
            and type(value.get("deadline_at")) is str
            and isinstance(value.get("added"), list) and isinstance(value.get("removed"), list)
            and all(type(n) is str and _IFNAME.fullmatch(n)
                    for n in value["added"] + value["removed"])
            and isinstance(tables, dict)
            and set(tables) == {f"{f} {n}" for f, n in NEXUS_TABLES}
            and isinstance(value.get("roles"), dict))


# -- the verbs' work ---------------------------------------------------------------


@dataclass(frozen=True)
class Result:
    code: str
    #: `ok`, `refused` (nothing changed) or `failed`.
    exit_status: str
    data: Optional[dict] = None
    #: Written to the ledger's result record; never a secret.
    record: Optional[dict] = None


class NetRoles:
    """State, plan, apply, confirm and rollback, and the automatic revert."""

    def __init__(self, host: Host, *, pending_path: str = NET_PENDING,
                 monotonic: Callable[[], float] = time.monotonic,
                 clock: Callable[[], float] = time.time):
        self.host = host
        self.pending_path = pending_path
        self.monotonic = monotonic
        self.clock = clock

    # -- pending file ---------------------------------------------------------

    def _load(self):
        """The pending apply, None, or "corrupt"."""
        try:
            with open(self.pending_path, "rb") as handle:
                value = json.loads(handle.read(1 << 20).decode("utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return "corrupt"
        return value if _valid_pending(value) else "corrupt"

    def _save(self, value: dict) -> bool:
        directory = os.path.dirname(self.pending_path)
        temporary = os.path.join(directory, ".net-pending.tmp")
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write((json.dumps(value, sort_keys=True) + "\n").encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.pending_path)
            dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
            return True
        except OSError:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            return False

    def _forget(self) -> None:
        try:
            os.unlink(self.pending_path)
        except FileNotFoundError:
            pass

    def _remaining(self, pending: dict) -> int:
        return max(0, int(pending["deadline_monotonic"] - self.monotonic()))

    # -- verbs ---------------------------------------------------------------

    def state(self, arguments: dict) -> Result:
        snapshot = self.host.snapshot()
        if snapshot is None:
            return Result("net_tools_unavailable", "failed")
        pending = self._load()
        shown = None
        if pending == "corrupt":
            shown = {"unreadable": True}
        elif pending is not None:
            shown = {"applied_at": pending.get("applied_at"), "deadline_at": pending["deadline_at"],
                     "remaining_seconds": self._remaining(pending), "roles": pending["roles"]}
        return Result("net_state_read", "ok", {
            "devices": [d.public() for d in snapshot.devices],
            "current_roles": snapshot.current_roles(),
            "ap_interface": snapshot.ap,
            "ap": ap_public(self.host.ap_status(), snapshot),
            "bridge": {"name": BRIDGE, "exists": snapshot.bridge_exists,
                       "address": snapshot.bridge_ipv4},
            "edge_gateway_rules": snapshot.edge_gateway_rules,
            "role_labels": ROLE_LABELS_JA,
            "pending": shown,
            "rollback_seconds": NET_ROLLBACK_S,
        })

    def plan(self, arguments: dict) -> Result:
        snapshot = self.host.snapshot()
        if snapshot is None:
            return Result("net_tools_unavailable", "failed")
        plan = make_plan(snapshot, arguments["roles"])
        return Result("net_plan_blocked" if plan.errors else "net_plan_ready",
                      "refused" if plan.errors else "ok", plan.public())

    def apply(self, arguments: dict, request_id: str) -> Result:
        if self._load() is not None:
            return Result("net_pending", "refused")
        snapshot = self.host.snapshot()
        if snapshot is None:
            return Result("net_tools_unavailable", "refused")
        plan = make_plan(snapshot, arguments["roles"])
        if plan.errors:
            return Result("net_plan_blocked", "refused", plan.public())
        if plan.digest != arguments["plan"]:
            return Result("net_plan_changed", "refused", plan.public())
        tables = self.host.tables()
        if tables is None:
            return Result("net_tools_unavailable", "refused")
        now, mono = self.clock(), self.monotonic()
        pending = {
            "schema": PENDING_SCHEMA, "request_id": request_id,
            "boot_id": self.host.boot_id(), "applied_at": _iso(now),
            "deadline_at": _iso(now + NET_ROLLBACK_S),
            "deadline_monotonic": mono + NET_ROLLBACK_S,
            "roles": dict(plan.roles),
            "added": [n for a, n in plan.ports if a == "add"],
            "removed": [n for a, n in plan.ports if a == "remove"],
            "tables_before": tables,
        }
        record = {
            "plan": plan.digest,
            "steps": [" ".join(argv) for argv in plan.steps()],
            "ruleset_sha256": _sha256(plan.ruleset),
            "tables_before_sha256": {k: _sha256(v) for k, v in tables.items()},
            "ports_added": pending["added"], "ports_removed": pending["removed"],
            "deadline_at": pending["deadline_at"],
        }
        # Saved before anything changes, so that a stop in the middle still reverts.
        if not self._save(pending):
            return Result("net_not_saved", "refused", record=record)
        for argv in plan.steps():
            rc, _ = self.host.run(argv, plan.ruleset) if argv[0] == NFT else self.host.run(argv)
            if rc != 0:
                restored = self._restore(pending)
                record = {**record, "failed_step": " ".join(argv), "restored": restored}
                if restored:
                    self._forget()
                    return Result("net_apply_failed", "failed", record=record)
                # Kept: the revert is tried again by `tick`.
                pending["deadline_monotonic"] = self.monotonic() + RETRY_S
                self._save(pending)
                return Result("net_apply_failed_unrestored", "failed", record=record)
        return Result("net_applied", "ok", {"remaining_seconds": NET_ROLLBACK_S,
                                            "deadline_at": pending["deadline_at"],
                                            "plan": plan.digest}, record)

    def confirm(self, arguments: dict) -> Result:
        pending = self._load()
        if pending is None:
            return Result("net_nothing_pending", "refused")
        if pending == "corrupt":
            return Result("net_rollback_failed", "failed")
        if self.monotonic() >= pending["deadline_monotonic"]:
            restored = self._restore(pending)
            if restored:
                self._forget()
                return Result("net_confirm_too_late", "refused",
                              record={"apply_request_id": pending["request_id"], "restored": True})
            return Result("net_rollback_failed", "failed",
                          record={"apply_request_id": pending["request_id"], "restored": False})
        self._forget()
        return Result("net_confirmed", "ok", record={"apply_request_id": pending["request_id"],
                                                     "roles": pending["roles"]})

    def rollback(self, arguments: dict, *, reason: str = "operator") -> Result:
        pending = self._load()
        if pending is None:
            return Result("net_nothing_pending", "refused")
        if pending == "corrupt":
            return Result("net_rollback_failed", "failed")
        record = {"apply_request_id": pending["request_id"], "reason": reason}
        if self._restore(pending):
            self._forget()
            return Result("net_rolled_back", "ok", record={**record, "restored": True})
        pending["deadline_monotonic"] = self.monotonic() + RETRY_S
        self._save(pending)
        return Result("net_rollback_failed", "failed", record={**record, "restored": False})

    # -- revert --------------------------------------------------------------

    def _restore(self, pending: dict) -> bool:
        """Undo exactly what apply changed: its bridge ports, then the two tables."""
        script = _restore_script(pending["tables_before"])
        ok = script is not None
        for name in pending["added"]:
            rc, _ = self.host.run([IP, "link", "set", "dev", name, "nomaster"])
            ok = ok and rc == 0
        for name in pending["removed"]:
            rc, _ = self.host.run([IP, "link", "set", "dev", name, "master", BRIDGE])
            ok = ok and rc == 0
        if script is not None:
            rc, _ = self.host.run([NFT, "-f", "-"], script)
            ok = ok and rc == 0
        return ok

    def due(self) -> Optional[str]:
        """What `tick` would do now: `reboot`, `timeout` or None."""
        pending = self._load()
        if pending is None or pending == "corrupt":
            return None
        if pending["boot_id"] != self.host.boot_id():
            return "reboot"
        if self.monotonic() >= pending["deadline_monotonic"]:
            return "timeout"
        return None

    def tick(self, unattended: Callable[[str, dict, Callable[[], Result]], None]) -> None:
        """Called between requests: revert an apply whose time is up.

        After a reboot the kernel state is the boot's own again, and the
        saved ports and tables describe a state that no longer exists, so
        nothing is run; the record says so.
        """
        due = self.due()
        if due == "reboot":
            pending = self._load()

            def forget() -> Result:
                self._forget()
                return Result("net_reverted_by_reboot", "ok",
                              record={"apply_request_id": pending["request_id"]})

            unattended("net.rollback", {"reason": "reboot"}, forget)
        elif due == "timeout":
            unattended("net.rollback", {"reason": "timeout"},
                       lambda: self.rollback({}, reason="timeout"))
