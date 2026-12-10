"""Network role assignment for the pilot tablet (field console prototype).

Lists the physical network devices, proposes a role for each (external
uplink, internal protected LAN, or unused), renders a plan of files and
commands, and applies it with a backup and an automatic rollback timer.

This is a prototype outside the Nexus package. It changes host networking as
root, so it is not part of the observe/explain/show core; Edge stays the only
decision and enforcement authority.

CLI (run as root for apply/confirm/rollback):

    python3 -I tools/field_console/netroles.py list
    python3 -I tools/field_console/netroles.py plan  --role IF=external --role IF=internal ...
    python3 -I tools/field_console/netroles.py apply --role IF=external ... [--keep-current | --ssid SSID]
    python3 -I tools/field_console/netroles.py confirm
    python3 -I tools/field_console/netroles.py rollback [BACKUP_DIR]

A Wi-Fi passphrase is read from the terminal (no echo) or, with
--passphrase-stdin, from one line of standard input. It is never accepted as
an argument, never logged, and only written to a root-only 0600
NetworkManager keyfile.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

SCHEMA_ROLES = "azazel-field-console/network-roles/v1"
SCHEMA_MANIFEST = "azazel-field-console/netroles-backup/v1"

EXTERNAL, INTERNAL, UNUSED = "external", "internal", "unused"
ROLES = (EXTERNAL, INTERNAL, UNUSED)
ROLE_LABELS = {EXTERNAL: "外部（上流）", INTERNAL: "内部", UNUSED: "使わない"}

UPLINK_WIRED, UPLINK_WIFI_NEW, UPLINK_WIFI_KEEP = "wired", "wifi-new", "wifi-keep"

BRIDGE = "br0"
LAN_ADDRESS = "172.16.0.254"
#: The decoy relay ports (tools/edge_decoy): Edge redirects 22 to 12222, 80/8080 to 18080.
DECOY_RELAY_PORTS = "12222, 18080"
LAN_PREFIX = 24
LAN_NETWORK = "172.16.0.0/24"

HELPER = "/usr/local/libexec/azazel-debian-gateway"
GATEWAY_UNIT = "azazel-debian-gateway.service"
AP_UNIT = "azazel-debian-gateway-ap.service"
DNS_UNIT = "azazel-debian-gateway-dns.service"
GATEWAY_UNITS = (GATEWAY_UNIT, AP_UNIT, DNS_UNIT)
ROLLBACK_UNIT = "azazel-netroles-rollback"
ROLLBACK_SECONDS = 180

#: Host paths, relative to Env.root. Everything this tool writes or removes is
#: one of these (or a drop-in under SYSTEMD_DIR named DROPIN_NAME).
SYS_NET = "sys/class/net"
PROC_ROUTE = "proc/net/route"
PROC_TCP = ("proc/net/tcp", "proc/net/tcp6")
NETWORKD_DIR = "etc/systemd/network"
PROTECTED_NETWORK = NETWORKD_DIR + "/10-azazel-protected.network"
UPLINK_NETWORK = NETWORKD_DIR + "/10-azazel-uplink.network"
BRIDGE_NETDEV = NETWORKD_DIR + "/10-azazel-gateway.netdev"
NM_CONF = "etc/NetworkManager/conf.d/azazel-unmanaged.conf"
NM_CONN_DIR = "etc/NetworkManager/system-connections"
UPLINK_WIFI_FILE = NM_CONN_DIR + "/azazel-uplink.nmconnection"
UPLINK_WIRED_FILE = NM_CONN_DIR + "/azazel-uplink-wired.nmconnection"
HOSTAPD_CONF = "etc/hostapd/azazel-gateway.conf"
NFT_FILE = "etc/nftables.d/azazel-debian-gateway.nft"
SYSTEMD_DIR = "etc/systemd/system"
DROPIN_NAME = "50-field-console.conf"
UNIT_SEARCH = ("etc/systemd/system", "usr/local/lib/systemd/system",
               "usr/lib/systemd/system", "lib/systemd/system")
ROLES_FILE = "etc/azazel/field-console/network-roles.json"
AP_ASSIGNED_FLAG = "/etc/azazel/field-console/ap-assigned"
STATE_DIR = "var/lib/azazel/field-console/netroles"

NFT_TABLE = ("inet", "azazel_gateway")
NFT_NAT_TABLE = ("ip", "azazel_gateway_nat")

SECRET_MASK = "（入力された値。表示も記録もしません）"


class NetRolesError(Exception):
    """A refusal with a Japanese message for the operator."""


def default_runner(argv: list[str], timeout: float = 60.0) -> tuple[int, str]:
    """Run a command without a shell. Arguments never carry a secret."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, type(exc).__name__
    return done.returncode, done.stdout


@dataclass
class Env:
    """Where the host is. Tests point `root` at a temporary tree."""

    root: Path = Path("/")
    runner: Callable[..., tuple[int, str]] = default_runner
    clock: Callable[[], float] = time.time
    python: str = sys.executable
    tool: str = str(Path(__file__).resolve())
    chown: bool = True

    def path(self, relative: str) -> Path:
        return self.root / relative

    def host(self, relative: str) -> str:
        """The absolute host path, as written into unit files and commands."""
        return "/" + relative


# -- discovery -----------------------------------------------------------------

@dataclass
class Device:
    name: str
    wireless: bool
    usb: bool
    carrier: Optional[bool]
    operstate: str
    phy: Optional[str] = None
    ap_capable: Optional[bool] = None
    nm_connected: bool = False
    management: bool = False
    label: str = ""

    @property
    def kind(self) -> str:
        return ("usb" if self.usb else "builtin") + ("-wifi" if self.wireless else "-wired")

    def public(self) -> dict:
        return {"interface": self.name, "label": self.label, "kind": self.kind,
                "wireless": self.wireless, "bus": "usb" if self.usb else "builtin",
                "carrier": self.carrier, "operstate": self.operstate,
                "ap_capable": self.ap_capable, "nm_connected": self.nm_connected,
                "management": self.management}


def _read(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _skip(name: str, entry: Path) -> bool:
    if name == "lo" or name.startswith("br") or name.startswith("p2p-dev"):
        return True
    return not (entry / "device").exists()


def _ap_capable(env: Env, phy: Optional[str]) -> Optional[bool]:
    if not phy:
        return None
    rc, out = env.runner(["iw", "phy", phy, "info"])
    if rc != 0:
        return None
    return any(line.strip() == "* AP" for line in out.splitlines())


def _nm_connected(env: Env) -> set[str]:
    """Devices NetworkManager reports as connected (nmcli terse output)."""
    rc, out = env.runner(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"])
    if rc != 0:
        return set()
    connected = set()
    for line in out.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) >= 3 and parts[2] == "connected":
            connected.add(parts[0].replace("\\:", ":"))
    return connected


def _default_route_interfaces(env: Env) -> set[str]:
    text = _read(env.path(PROC_ROUTE)) or ""
    found = set()
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 2 and cols[1] == "00000000":
            found.add(cols[0])
    return found


def _ssh_peers(env: Env) -> set[str]:
    """IPv4 addresses of established connections to local port 22."""
    peers = set()
    for relative in PROC_TCP:
        text = _read(env.path(relative)) or ""
        for line in text.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 4 or cols[3] != "01":
                continue
            local, remote = cols[1], cols[2]
            if not local.endswith(":0016"):
                continue
            address = remote.split(":")[0]
            if len(address) == 8:
                raw = bytes.fromhex(address)[::-1]
            elif len(address) == 32 and address[:24] == "0000000000000000FFFF0000":
                raw = bytes.fromhex(address[24:])[::-1]
            else:
                continue
            peers.add(".".join(str(b) for b in raw))
    return peers


def management_interfaces(env: Env) -> set[str]:
    """The default-route interface and the interfaces SSH clients arrive on."""
    found = _default_route_interfaces(env)
    for peer in sorted(_ssh_peers(env)):
        rc, out = env.runner(["ip", "-o", "route", "get", peer])
        match = re.search(r"\bdev\s+(\S+)", out) if rc == 0 else None
        if match:
            found.add(match.group(1))
    return found


def _label(devices: list[Device]) -> None:
    names = {"builtin-wired": "本体 LAN", "usb-wired": "キーボード LAN",
             "builtin-wifi": "本体 Wi-Fi", "usb-wifi": "外付け Wi-Fi"}
    for kind, base in names.items():
        same = [d for d in devices if d.kind == kind]
        for index, device in enumerate(same, 1):
            device.label = base if len(same) == 1 else f"{base} {index}"


def discover(env: Env) -> list[Device]:
    base = env.path(SYS_NET)
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    nm = _nm_connected(env)
    management = management_interfaces(env)
    devices = []
    for name in names:
        entry = base / name
        if _skip(name, entry):
            continue
        resolved = os.path.realpath(entry) + "|" + os.path.realpath(entry / "device")
        wireless = (entry / "wireless").is_dir() or (entry / "phy80211").exists()
        phy = None
        if (entry / "phy80211").exists():
            phy = os.path.basename(os.path.realpath(entry / "phy80211"))
        carrier_text = _read(entry / "carrier")
        device = Device(
            name=name, wireless=wireless, usb="/usb" in resolved,
            carrier=None if carrier_text not in ("0", "1") else carrier_text == "1",
            operstate=_read(entry / "operstate") or "unknown", phy=phy,
            nm_connected=name in nm, management=name in management)
        if wireless:
            device.ap_capable = _ap_capable(env, phy)
        devices.append(device)
    _label(devices)
    return devices


# -- roles: proposal and validation --------------------------------------------

def default_roles(devices: list[Device]) -> dict[str, str]:
    """Built-in devices are internal; one USB device is the uplink.

    Keyboard LAN wins when it has carrier, otherwise the external Wi-Fi. The
    other USB devices are unused. Without any USB device the interface that
    carries the default route (the management path) stays the uplink.
    """
    roles: dict[str, str] = {}
    ap_taken = False
    for device in devices:
        if device.usb:
            roles[device.name] = UNUSED
        elif device.wireless:
            if not ap_taken and device.ap_capable is not False:
                roles[device.name] = INTERNAL
                ap_taken = True
            else:
                roles[device.name] = UNUSED
        else:
            roles[device.name] = INTERNAL
    ranked = (
        [d for d in devices if d.kind == "usb-wired" and d.carrier],
        [d for d in devices if d.kind == "usb-wifi"],
        [d for d in devices if d.kind == "usb-wired"],
        [d for d in devices if d.management],
        [d for d in devices if not d.wireless and d.carrier],
        list(devices),
    )
    for group in ranked:
        if group:
            chosen = group[0]
            if chosen.wireless and roles.get(chosen.name) == INTERNAL:
                for other in devices:  # hand the AP to another capable radio
                    if (other is not chosen and other.wireless and not other.usb
                            and other.ap_capable is not False):
                        roles[other.name] = INTERNAL
                        break
            roles[chosen.name] = EXTERNAL
            break
    return roles


@dataclass
class Uplink:
    mode: str = ""
    ssid: str = ""
    passphrase: str = field(default="", repr=False)

    def public(self) -> dict:
        return {"mode": self.mode, "ssid": self.ssid,
                "passphrase": SECRET_MASK if self.passphrase else ""}


def _bad_keyfile_text(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _keyfile_escape(value: str) -> str:
    """GKeyFile value escaping for a single-line value."""
    text = value.replace("\\", "\\\\")
    if text.startswith(" "):
        text = "\\s" + text[1:]
    return text


def validate(devices: list[Device], roles: dict[str, str], uplink: Uplink) -> tuple[list[str], list[str]]:
    """(errors, warnings). Errors block apply; warnings are shown only."""
    errors: list[str] = []
    warnings: list[str] = []
    by_name = {d.name: d for d in devices}
    for name, role in roles.items():
        if name not in by_name:
            # A device unplugged since the roles were saved: harmless when it had
            # no role, an error only when it was meant to carry traffic.
            if role != UNUSED:
                errors.append(f"{name} という機器は見つかりません（外したか、つながっていません）。")
            continue
        if role not in ROLES:
            errors.append(f"{name} の役割「{role}」は使えません。")
    if errors:
        return errors, warnings
    missing = [d.label for d in devices if d.name not in roles]
    if missing:
        errors.append("役割が決まっていない機器があります: " + "、".join(missing))
    external = [by_name[n] for n, r in roles.items() if r == EXTERNAL]
    internal = [by_name[n] for n, r in roles.items() if r == INTERNAL]
    internal_wifi = [d for d in internal if d.wireless]
    internal_wired = [d for d in internal if not d.wireless]
    if len(external) != 1:
        errors.append("外部（上流）はちょうど 1 つ選んでください（"
                      + (f"いまは {len(external)} つ" if external else "いまは選ばれていません") + "）。")
    if len(internal_wifi) > 1:
        errors.append("内部にできる Wi-Fi は 1 つだけです（アクセスポイントになります）。")
    for device in internal_wifi:
        if device.ap_capable is False:
            errors.append(f"{device.label}（{device.name}）はアクセスポイントになれないため、内部にできません。")
        elif device.ap_capable is None:
            warnings.append(f"{device.label}（{device.name}）がアクセスポイントになれるか確認できませんでした。")
    if len(external) == 1:
        wan = external[0]
        if wan.wireless:
            if uplink.mode == UPLINK_WIFI_KEEP:
                if not wan.nm_connected:
                    errors.append(f"{wan.label} はいま接続されていないため「今の接続をそのまま使う」は選べません。")
            elif uplink.mode == UPLINK_WIFI_NEW:
                ssid_bytes = len(uplink.ssid.encode("utf-8"))
                if not 1 <= ssid_bytes <= 32 or _bad_keyfile_text(uplink.ssid):
                    errors.append("SSID は 1〜32 バイトで、制御文字を含めないでください。")
                psk = uplink.passphrase
                hex64 = re.fullmatch(r"[0-9A-Fa-f]{64}", psk) is not None
                if not (hex64 or (8 <= len(psk) <= 63 and all(32 <= ord(c) <= 126 for c in psk))):
                    errors.append("パスフレーズは 8〜63 文字の英数記号（または 64 桁の 16 進）で入力してください。")
            else:
                errors.append("外部の Wi-Fi は「今の接続をそのまま使う」か、SSID とパスフレーズの入力が必要です。")
        elif wan.carrier is False:
            warnings.append(f"{wan.label}（{wan.name}）にケーブルの接続（リンク）がありません。")
    for device in devices:
        role = roles.get(device.name)
        if device.management and role in (INTERNAL, UNUSED):
            warnings.append(f"SSH に使っている{device.label}を{ROLE_LABELS[role]}にすると、"
                            "この Mac からの接続が切れます。")
    if not internal_wifi:
        warnings.append("内部の Wi-Fi が無いと Edge の観測の前提（有線・AP・上流の 3 つ）を満たしません。")
    if not internal_wired:
        warnings.append("内部の有線が無いと Edge の観測の前提（有線・AP・上流の 3 つ）を満たしません。")
    if roles != default_roles(devices):
        warnings.append("既定の割り当てと違います（そのまま反映できます）。")
    return errors, warnings


# -- rendering -----------------------------------------------------------------

@dataclass
class FileChange:
    path: str              # relative to Env.root
    action: str            # "write" or "remove"
    content: str = field(default="", repr=False)
    mode: int = 0o644
    display: str = ""      # what the operator sees; never a secret
    note: str = ""

    def public(self, env: Env) -> dict:
        return {"path": env.host(self.path), "action": self.action,
                "mode": oct(self.mode) if self.action == "write" else None,
                "display": self.display, "note": self.note}


@dataclass
class Plan:
    roles: dict[str, str]
    devices: list[Device]
    uplink: Uplink
    errors: list[str]
    warnings: list[str]
    files: list[FileChange]
    commands: list[list[str]]
    restart: list[str]
    stop: list[str]

    @property
    def wan(self) -> Optional[Device]:
        found = [d for d in self.devices if self.roles.get(d.name) == EXTERNAL]
        return found[0] if len(found) == 1 else None

    def public(self, env: Env) -> dict:
        return {
            "roles": [{"interface": d.name, "label": d.label, "role": self.roles.get(d.name),
                       "role_label": ROLE_LABELS.get(self.roles.get(d.name, ""), "不明")}
                      for d in self.devices],
            "uplink": self.uplink.public(),
            "errors": list(self.errors), "warnings": list(self.warnings),
            "files": [f.public(env) for f in self.files],
            "commands": [" ".join(c) for c in self.commands],
            "rollback_seconds": ROLLBACK_SECONDS,
        }

    def text(self, env: Env) -> str:
        data = self.public(env)
        lines = ["役割:"]
        lines += [f"  {r['label']} ({r['interface']}): {r['role_label']}" for r in data["roles"]]
        for title, key in (("止める理由", "errors"), ("注意", "warnings")):
            if data[key]:
                lines.append(title + ":")
                lines += [f"  - {m}" for m in data[key]]
        lines.append("書き換えるファイル:")
        for f in data["files"]:
            verb = "書く" if f["action"] == "write" else "消す"
            lines.append(f"  [{verb}] {f['path']}" + (f" ({f['note']})" if f["note"] else ""))
            lines += ["      " + line for line in f["display"].splitlines()]
        lines.append("実行するコマンド:")
        lines += [f"  $ {c}" for c in data["commands"]]
        return "\n".join(lines) + "\n"


def render_protected(wired: list[str]) -> str:
    return ("# Written by the Azazel field console (prototype).\n"
            "# Internal wired devices join the protected bridge.\n"
            "[Match]\n"
            f"Name={' '.join(wired)}\n\n"
            "[Network]\n"
            f"Bridge={BRIDGE}\n")


def render_unmanaged(names: list[str]) -> str:
    text = ("# Written by the Azazel field console (prototype).\n"
            "# Internal and unused devices are left to systemd-networkd and hostapd;\n"
            "# NetworkManager manages only the uplink.\n"
            "[keyfile]\n")
    if names:
        text += "unmanaged-devices=" + ";".join(f"interface-name:{n}" for n in names) + "\n"
    return text


def _conn_uuid(conn_id: str, interface: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"azazel-field-console/{conn_id}/{interface}"))


def render_wired_uplink(interface: str) -> str:
    conn_id = "azazel-uplink-wired"
    return ("[connection]\n"
            f"id={conn_id}\n"
            f"uuid={_conn_uuid(conn_id, interface)}\n"
            "type=ethernet\n"
            f"interface-name={interface}\n"
            "autoconnect=true\n"
            "autoconnect-priority=100\n\n"
            "[ethernet]\n\n"
            "[ipv4]\n"
            "method=auto\n\n"
            "[ipv6]\n"
            "method=disabled\n")


def render_wifi_uplink(interface: str, ssid: str, psk: Optional[str]) -> str:
    """The keyfile; with psk None the passphrase line is masked for display."""
    conn_id = "azazel-uplink"
    psk_line = "psk=" + (_keyfile_escape(psk) if psk is not None else SECRET_MASK)
    return ("[connection]\n"
            f"id={conn_id}\n"
            f"uuid={_conn_uuid(conn_id, interface)}\n"
            "type=wifi\n"
            f"interface-name={interface}\n"
            "autoconnect=true\n"
            "autoconnect-priority=100\n\n"
            "[wifi]\n"
            "mode=infrastructure\n"
            f"ssid={_keyfile_escape(ssid)}\n\n"
            "[wifi-security]\n"
            "key-mgmt=wpa-psk\n"
            f"{psk_line}\n\n"
            "[ipv4]\n"
            "method=auto\n\n"
            "[ipv6]\n"
            "method=disabled\n")


def render_nft(wan: str, old_tables: list[tuple[str, str]] = ()) -> str:
    """The gateway ruleset for one uplink. Idempotent: each table is created
    if absent, deleted, and declared again, so `nft --file` can be rerun."""
    tables = [NFT_TABLE, NFT_NAT_TABLE]
    lines = ["#!/usr/sbin/nft -f",
             "# Written by the Azazel field console (prototype).",
             f"# Uplink (WAN): {wan}. Protected LAN: {BRIDGE} {LAN_NETWORK}.",
             ""]
    # Every table this file ever wrote is emptied first ("table" then "delete" is
    # nft's idempotent idiom); skipping one that already existed appended the new
    # rules to the old ones on each reload.
    for family, name in dict.fromkeys([*old_tables, *tables]):
        lines += [f"table {family} {name}", f"delete table {family} {name}"]
    w = f'"{wan}"'
    b = f'"{BRIDGE}"'
    lines += [
        "",
        f"table {NFT_TABLE[0]} {NFT_TABLE[1]} {{",
        "\tchain input {",
        "\t\ttype filter hook input priority filter; policy drop;",
        '\t\tiifname "lo" accept',
        f"\t\tiifname {w} ct state established,related accept",
        f"\t\tiifname {w} tcp dport 22 accept",
        f"\t\tiifname {b} ip daddr {LAN_ADDRESS} tcp dport {{ 22, 53 }} accept",
        f"\t\tiifname {b} ip daddr {LAN_ADDRESS} udp dport 53 accept",
        f"\t\tiifname {b} udp sport 68 udp dport 67 accept",
        f"\t\tiifname {b} ip daddr {LAN_ADDRESS} icmp type echo-request accept",
        # The decoy relay (tools/edge_decoy, owner 2026-12-10): reached only by
        # an upstream flow that Azazel-Edge redirected (conntrack says it was
        # NATed); a direct connection to these ports is dropped.
        f'\t\tiifname {w} ct status dnat tcp dport {{ {DECOY_RELAY_PORTS} }} accept comment "edge redirect to decoy"',
        # Replies from the decoy namespace to the relay; the decoy itself may
        # start nothing (tools/edge_decoy also drops it in table azazel_decoy).
        '\t\tiifname "azdcy-h" ct state established,related accept',
        "\t}",
        "\tchain forward {",
        "\t\ttype filter hook forward priority filter; policy drop;",
        f"\t\tiifname {b} oifname {w} ct state new,established,related accept",
        f"\t\tiifname {w} oifname {b} ct state established,related accept",
        "\t}",
        "}",
        "",
        f"table {NFT_NAT_TABLE[0]} {NFT_NAT_TABLE[1]} {{",
        "\tchain postrouting {",
        "\t\ttype nat hook postrouting priority srcnat; policy accept;",
        f"\t\toifname {w} ip saddr {LAN_NETWORK} masquerade",
        "\t}",
        "}",
        "",
    ]
    return "\n".join(lines)


def nft_tables(text: str) -> list[tuple[str, str]]:
    found = []
    for match in re.finditer(r"^\s*table\s+(ip|ip6|inet|arp|bridge|netdev)\s+([A-Za-z0-9_\-]+)",
                             text or "", re.M):
        pair = (match.group(1), match.group(2))
        if pair not in found:
            found.append(pair)
    return found


def _unit_exec_lines(env: Env, unit: str) -> tuple[Optional[list[tuple[str, str]]], str]:
    """The main unit file's Exec* lines of [Service] (drop-ins ignored), and Type."""
    for directory in UNIT_SEARCH:
        path = env.path(f"{directory}/{unit}")
        if not path.is_file():
            continue
        text = (_read(path) or "").replace("\\\n", " ")
        section, lines, unit_type = "", [], "simple"
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line
                continue
            if section != "[Service]" or "=" not in line or line.startswith(("#", ";")):
                continue
            key, value = (part.strip() for part in line.split("=", 1))
            if key in ("ExecStartPre", "ExecStart", "ExecStartPost"):
                if value:
                    lines.append((key, value))
                else:
                    lines = [entry for entry in lines if entry[0] != key]
            elif key == "Type":
                unit_type = value
        return lines, unit_type
    return None, ""


_BRIDGE_RE = re.compile(r"^(.*?\S*azazel-debian-gateway)\s+network\s+bridge\b")
_AP_RE = re.compile(r"^(.*?\S*azazel-debian-gateway)\s+network\s+ap\b")
_LINK_UP_RE = re.compile(r"\bip\s+(?:-\S+\s+)*link\s+set\s+(?:dev\s+)?(\S+)\s+up\b")
_ADDR_RE = re.compile(r"\bip\s+(?:-\S+\s+)*addr(?:ess)?\s+(?:replace|add)\b.*\bdev\s+(\S+)")


def _fallback_lines(unit: str) -> list[tuple[str, str]]:
    if unit == GATEWAY_UNIT:
        return [("ExecStartPre", "/usr/sbin/sysctl --write net.ipv4.ip_forward=1"),
                ("ExecStartPre", f"{HELPER} network bridge IFACE"),
                ("ExecStart", "/usr/sbin/nft --file /" + NFT_FILE)]
    if unit == AP_UNIT:
        return [("ExecStartPre", f"{HELPER} network ap IFACE"),
                ("ExecStart", "/usr/sbin/hostapd /" + HOSTAPD_CONF)]
    return []


def render_dropin(env: Env, unit: str, wired: list[str], ap: Optional[str],
                  physical: set[str], warnings: list[str]) -> Optional[str]:
    """A drop-in that names the new interfaces, or None when nothing changes."""
    lines, unit_type = _unit_exec_lines(env, unit)
    if lines is None:
        lines, unit_type = _fallback_lines(unit), "oneshot"
        if lines:
            warnings.append(f"{unit} の定義が見つからないため、試作の既定の起動手順で上書きします。")
    out: list[tuple[str, str]] = []
    for key, value in lines:
        if _BRIDGE_RE.match(value):
            prefix = _BRIDGE_RE.match(value).group(1)
            for name in wired:
                out.append((key, f"{prefix} network bridge {name}"))
            continue
        if _AP_RE.match(value):
            if ap:
                out.append((key, f"{_AP_RE.match(value).group(1)} network ap {ap}"))
            continue
        addr = _ADDR_RE.search(value)
        if addr and addr.group(1) != BRIDGE:
            continue  # the uplink address now comes from DHCP (NetworkManager)
        link_up = _LINK_UP_RE.search(value)
        if link_up and link_up.group(1) in physical and link_up.group(1) not in set(wired) | {ap}:
            continue  # the uplink link state is NetworkManager's now
        out.append((key, value))
        named = physical & set(re.split(r"[\s=,:]+", value)) - set(wired) - {ap}
        if named:
            warnings.append(f"{unit} の起動手順に {', '.join(sorted(named))} が残っています。確認してください。")
    if out == lines:
        return None
    starts = [index for index, entry in enumerate(out) if entry[0] == "ExecStart"]
    if len(starts) > 1 and unit_type != "oneshot":
        # Only a oneshot unit may have several ExecStart=; run the extra ones first.
        out = [("ExecStartPre", value) if index in starts[:-1] else (key, value)
               for index, (key, value) in enumerate(out)]
        out.sort(key=lambda e: ("ExecStartPre", "ExecStart", "ExecStartPost").index(e[0]))
    text = ["# Written by the Azazel field console (prototype). Interfaces follow the",
            "# roles in /" + ROLES_FILE + ".", "[Service]",
            "ExecStartPre=", "ExecStart=", "ExecStartPost="]
    text += [f"{key}={value}" for key, value in out]
    return "\n".join(text) + "\n"


def render_ap_disabled() -> str:
    return ("# Written by the Azazel field console (prototype).\n"
            "# No internal Wi-Fi is assigned, so the access point stays off. The flag\n"
            "# file is never created by the console.\n"
            "[Unit]\n"
            f"ConditionPathExists={AP_ASSIGNED_FLAG}\n")


def render_roles(devices: list[Device], roles: dict[str, str], uplink: Uplink, now: float) -> str:
    record = {
        "schema": SCHEMA_ROLES,
        "written_at": datetime.fromtimestamp(now, timezone.utc).isoformat().replace("+00:00", "Z"),
        "devices": [{"interface": d.name, "label": d.label, "kind": d.kind,
                     "role": roles.get(d.name)} for d in devices],
        "uplink_mode": uplink.mode,
    }
    return json.dumps(record, ensure_ascii=False, indent=1) + "\n"


def read_roles(env: Env) -> Optional[dict]:
    try:
        record = json.loads(env.path(ROLES_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict) or record.get("schema") != SCHEMA_ROLES:
        return None
    return record


def current_roles(env: Env) -> Optional[dict[str, str]]:
    record = read_roles(env)
    if not record:
        return None
    return {d.get("interface"): d.get("role") for d in record.get("devices", [])
            if isinstance(d, dict)}


def _hostapd_with_interface(text: str, ap: str) -> str:
    out, done = [], False
    for line in text.splitlines():
        if line.strip().startswith("interface=") and not done:
            out.append(f"interface={ap}")
            done = True
        else:
            out.append(line)
    if not done:
        out.insert(0, f"interface={ap}")
    return "\n".join(out) + "\n"


def make_plan(env: Env, devices: list[Device], roles: dict[str, str], uplink: Uplink) -> Plan:
    errors, warnings = validate(devices, roles, uplink)
    plan = Plan(roles=dict(roles), devices=devices, uplink=uplink, errors=errors,
                warnings=warnings, files=[], commands=[], restart=[], stop=[])
    if errors:
        return plan
    by_name = {d.name: d for d in devices}
    wan = by_name[next(n for n, r in roles.items() if r == EXTERNAL)]
    wired = [d.name for d in devices if roles[d.name] == INTERNAL and not d.wireless]
    ap_list = [d.name for d in devices if roles[d.name] == INTERNAL and d.wireless]
    ap = ap_list[0] if ap_list else None
    unmanaged = [d.name for d in devices if roles[d.name] != EXTERNAL]
    physical = {d.name for d in devices}
    files = plan.files

    previous = current_roles(env)
    if previous != roles:
        warnings.append("確定したあと、画面の上に出る「守りを組み直す」を押してください（約 20 分・再起動 2 回）。役割が変わると Edge の観測を記録し直す必要があります。")
    if not env.path(BRIDGE_NETDEV).exists():
        warnings.append(f"{BRIDGE} の定義（/{BRIDGE_NETDEV}）が見つかりません。既存のゲートウェイの設定を確認してください。")

    if wired:
        content = render_protected(wired)
        files.append(FileChange(PROTECTED_NETWORK, "write", content, 0o644, content,
                                "内部の有線を br0 に入れる"))
    elif env.path(PROTECTED_NETWORK).exists():
        files.append(FileChange(PROTECTED_NETWORK, "remove", note="内部の有線なし"))
    if env.path(UPLINK_NETWORK).exists():
        files.append(FileChange(UPLINK_NETWORK, "remove",
                                note="上流は systemd-networkd でなく NetworkManager が扱う"))
    content = render_unmanaged(unmanaged)
    files.append(FileChange(NM_CONF, "write", content, 0o644, content,
                            "内部と使わない機器を NetworkManager の管理から外す"))

    if wan.wireless and uplink.mode == UPLINK_WIFI_NEW:
        files.append(FileChange(
            UPLINK_WIFI_FILE, "write", render_wifi_uplink(wan.name, uplink.ssid, uplink.passphrase),
            0o600, render_wifi_uplink(wan.name, uplink.ssid, None),
            "root だけが読める 0600。パスフレーズはここにだけ書く"))
        if env.path(UPLINK_WIRED_FILE).exists():
            files.append(FileChange(UPLINK_WIRED_FILE, "remove", note="有線の上流をやめる"))
    elif wan.wireless:
        for stale in (UPLINK_WIFI_FILE, UPLINK_WIRED_FILE):
            if env.path(stale).exists():
                files.append(FileChange(stale, "remove", note="今の接続をそのまま使う"))
    else:
        content = render_wired_uplink(wan.name)
        files.append(FileChange(UPLINK_WIRED_FILE, "write", content, 0o600, content,
                                "有線の上流（DHCP）"))
        if env.path(UPLINK_WIFI_FILE).exists():
            files.append(FileChange(UPLINK_WIFI_FILE, "remove", note="Wi-Fi の上流をやめる"))

    if ap:
        hostapd = env.path(HOSTAPD_CONF)
        try:
            original = hostapd.read_text(encoding="utf-8")
        except OSError:
            plan.errors.append(f"hostapd の設定（/{HOSTAPD_CONF}）が読めません。")
            return plan
        mode = hostapd.stat().st_mode & 0o7777
        files.append(FileChange(HOSTAPD_CONF, "write", _hostapd_with_interface(original, ap), mode,
                                f"interface={ap}", "interface= 行だけを変える（他の行は表示しません）"))

    nft_path = env.path(NFT_FILE)
    old_tables = nft_tables(_read(nft_path) or "") if nft_path.exists() else []
    content = render_nft(wan.name, old_tables)
    files.append(FileChange(NFT_FILE, "write", content, 0o644, content, f"上流を {wan.name} にした規則"))

    for unit in GATEWAY_UNITS:
        dropin = f"{SYSTEMD_DIR}/{unit}.d/{DROPIN_NAME}"
        if unit == AP_UNIT and not ap:
            content = render_ap_disabled()
        else:
            content = render_dropin(env, unit, wired, ap, physical, warnings)
        if content is not None:
            files.append(FileChange(dropin, "write", content, 0o644, content, "起動手順を新しい割り当てに合わせる"))
        elif env.path(dropin).exists():
            files.append(FileChange(dropin, "remove", note="元の起動手順のままでよい"))

    roles_text = render_roles(devices, roles, uplink, env.clock())
    files.append(FileChange(ROLES_FILE, "write", roles_text, 0o644, roles_text, "選んだ役割の記録"))

    plan.restart = [GATEWAY_UNIT, DNS_UNIT] + ([AP_UNIT] if ap else [])
    plan.stop = [] if ap else [AP_UNIT]
    plan.commands = [["systemctl", "daemon-reload"], ["networkctl", "reload"],
                     ["nmcli", "general", "reload"], ["nmcli", "connection", "reload"]]
    if wan.wireless and uplink.mode == UPLINK_WIFI_KEEP:
        plan.commands.append(["nmcli", "device", "set", wan.name, "managed", "yes"])
    else:
        conn = "azazel-uplink" if wan.wireless else "azazel-uplink-wired"
        plan.commands.append(["nmcli", "connection", "up", "id", conn])
    plan.commands.append(["systemctl", "restart", *plan.restart])
    if plan.stop:
        plan.commands.append(["systemctl", "stop", *plan.stop])
    return plan


# -- apply, confirm, rollback ----------------------------------------------------

def _stamp(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _iso(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).isoformat().replace("+00:00", "Z")


def journal(env: Env, event: dict) -> None:
    directory = env.path(STATE_DIR)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    line = json.dumps({"at": _iso(env.clock()), **event}, ensure_ascii=False, sort_keys=True)
    fd = os.open(directory / "journal.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def _write_atomic(path: Path, data: bytes, mode: int, owner: Optional[tuple[int, int]], chown: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp = path.with_name(f".{path.name}.field-console-tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if chown and owner is not None:
            os.chown(tmp, *owner)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def _allowed(relative: str) -> bool:
    fixed = {PROTECTED_NETWORK, UPLINK_NETWORK, NM_CONF, UPLINK_WIFI_FILE, UPLINK_WIRED_FILE,
             HOSTAPD_CONF, NFT_FILE, ROLES_FILE}
    dropins = {f"{SYSTEMD_DIR}/{unit}.d/{DROPIN_NAME}" for unit in GATEWAY_UNITS}
    return relative in fixed or relative in dropins


def pending(env: Env) -> Optional[dict]:
    try:
        value = json.loads(env.path(STATE_DIR + "/pending.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def backup(env: Env, plan: Plan, stamp: str) -> Path:
    base = env.path(STATE_DIR)
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory = base / f"backup-{stamp}"
    directory.mkdir(mode=0o700)
    entries = []
    for index, change in enumerate(plan.files):
        target = env.path(change.path)
        entry = {"path": change.path, "existed": target.is_file()}
        if entry["existed"]:
            info = target.stat()
            copy = directory / f"{index:02d}-{target.name}"
            shutil.copy2(target, copy)
            os.chmod(copy, 0o600)
            entry.update(copy=copy.name, mode=info.st_mode & 0o7777, uid=info.st_uid, gid=info.st_gid)
        entries.append(entry)
    nft_old = nft_tables(_read(env.path(NFT_FILE)) or "")
    cleanup = [["nft", "delete", "table", fam, name] for fam, name in (NFT_TABLE, NFT_NAT_TABLE)
               if (fam, name) not in nft_old]
    manifest = {"schema": SCHEMA_MANIFEST, "created_at": _iso(env.clock()), "files": entries,
                "restart": list(GATEWAY_UNITS), "nft_cleanup": cleanup}
    _write_atomic(directory / "manifest.json",
                  (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode(), 0o600, None, False)
    return directory


def apply(env: Env, plan: Plan, *, schedule: bool = True) -> dict:
    if plan.errors:
        raise NetRolesError("割り当てに問題があるため反映しません: " + " ".join(plan.errors))
    if pending(env):
        raise NetRolesError("前回の反映がまだ確定していません。先に「確定」か「元に戻す」をしてください。")
    now = env.clock()
    directory = backup(env, plan, _stamp(now))
    if schedule:
        rc, _ = env.runner(["systemd-run", f"--unit={ROLLBACK_UNIT}", f"--on-active={ROLLBACK_SECONDS}",
                            "--description=Azazel field console network roles rollback",
                            env.python, "-I", env.tool, "rollback", str(directory)])
        if rc != 0:
            journal(env, {"event": "apply_refused", "reason": "rollback_timer_failed",
                          "backup": str(directory)})
            raise NetRolesError("自動で元に戻すタイマーを作れなかったため、何も変更していません。")
    for change in plan.files:
        target = env.path(change.path)
        if change.action == "write":
            _write_atomic(target, change.content.encode("utf-8"), change.mode, (0, 0), env.chown)
        elif target.exists():
            target.unlink()
    results = []
    for argv in plan.commands:
        rc, _ = env.runner(argv, timeout=90.0)
        results.append({"command": " ".join(argv), "rc": rc})
    deadline = now + ROLLBACK_SECONDS if schedule else None
    state = {"backup": str(directory), "applied_at": _iso(now), "deadline": deadline,
             "scheduled": schedule}
    _write_atomic(env.path(STATE_DIR + "/pending.json"),
                  (json.dumps(state) + "\n").encode(), 0o600, None, False)
    journal(env, {"event": "apply", "backup": str(directory),
                  "roles": [{"interface": d.name, "label": d.label, "role": plan.roles.get(d.name)}
                            for d in plan.devices],
                  "uplink_mode": plan.uplink.mode,
                  "files": [{"path": env.host(f.path), "action": f.action} for f in plan.files],
                  "commands": results, "rollback_scheduled": schedule})
    return {**state, "commands": results}


def confirm(env: Env) -> dict:
    state = pending(env)
    if not state:
        raise NetRolesError("確定を待っている反映はありません。")
    rc, _ = env.runner(["systemctl", "stop", f"{ROLLBACK_UNIT}.timer"])
    env.runner(["systemctl", "reset-failed", f"{ROLLBACK_UNIT}.service"])
    env.path(STATE_DIR + "/pending.json").unlink(missing_ok=True)
    journal(env, {"event": "confirm", "backup": state.get("backup"), "timer_stop_rc": rc})
    return {"confirmed": True, "backup": state.get("backup")}


def rollback(env: Env, backup_dir: Optional[str] = None) -> dict:
    state = pending(env)
    chosen = backup_dir or (state or {}).get("backup")
    if not chosen:
        raise NetRolesError("元に戻すバックアップがありません。")
    base = env.path(STATE_DIR).resolve()
    directory = Path(chosen).resolve()
    if directory.parent != base or not directory.name.startswith("backup-"):
        raise NetRolesError("バックアップの場所が正しくありません。")
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != SCHEMA_MANIFEST:
        raise NetRolesError("バックアップの記録が読めません。")
    restored, removed = [], []
    for entry in manifest["files"]:
        relative = entry["path"]
        if not _allowed(relative):
            raise NetRolesError(f"バックアップに想定外のファイルがあります: /{relative}")
        target = env.path(relative)
        if entry["existed"]:
            data = (directory / Path(entry["copy"]).name).read_bytes()
            _write_atomic(target, data, entry["mode"], (entry["uid"], entry["gid"]), env.chown)
            restored.append(env.host(relative))
        elif target.exists() or target.is_symlink():
            target.unlink()
            removed.append(env.host(relative))
    commands = [["systemctl", "daemon-reload"], ["networkctl", "reload"],
                ["nmcli", "general", "reload"], ["nmcli", "connection", "reload"],
                *manifest.get("nft_cleanup", []),
                ["systemctl", "restart", *manifest.get("restart", GATEWAY_UNITS)]]
    results = []
    for argv in commands:
        rc, _ = env.runner(argv, timeout=90.0)
        results.append({"command": " ".join(argv), "rc": rc})
    env.runner(["systemctl", "stop", f"{ROLLBACK_UNIT}.timer"])
    if state and Path(state.get("backup", "")).resolve() == directory:
        env.path(STATE_DIR + "/pending.json").unlink(missing_ok=True)
    journal(env, {"event": "rollback", "backup": str(directory), "restored": restored,
                  "removed": removed, "commands": results})
    return {"backup": str(directory), "restored": restored, "removed": removed, "commands": results}


# -- the view the console shows ------------------------------------------------

def overview(env: Env) -> dict:
    devices = discover(env)
    state = pending(env)
    remaining = None
    if state and state.get("deadline"):
        remaining = max(0, int(state["deadline"] - env.clock()))
    return {
        "devices": [d.public() for d in devices],
        "default_roles": default_roles(devices),
        "current_roles": current_roles(env),
        "role_labels": ROLE_LABELS,
        "pending": None if not state else {**state, "remaining_seconds": remaining},
        "lan": {"bridge": BRIDGE, "address": f"{LAN_ADDRESS}/{LAN_PREFIX}", "network": LAN_NETWORK},
    }


def plan_from_request(env: Env, body: dict) -> Plan:
    """Build a plan from the console's JSON. The passphrase lives only here."""
    roles = body.get("roles")
    if not isinstance(roles, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                              for k, v in roles.items()):
        raise NetRolesError("役割の指定が読めません。")
    raw = body.get("uplink") or {}
    if not isinstance(raw, dict):
        raise NetRolesError("上流の指定が読めません。")
    devices = discover(env)
    by_name = {d.name: d for d in devices}
    wan = [n for n, r in roles.items() if r == EXTERNAL]
    mode = str(raw.get("mode") or "")
    if len(wan) == 1 and wan[0] in by_name and not by_name[wan[0]].wireless:
        mode = UPLINK_WIRED
    uplink = Uplink(mode=mode, ssid=str(raw.get("ssid") or ""),
                    passphrase=str(raw.get("passphrase") or ""))
    return make_plan(env, devices, roles, uplink)


# -- CLI -------------------------------------------------------------------------

def _parse_roles(items: list[str]) -> dict[str, str]:
    roles = {}
    for item in items or []:
        name, sep, role = item.partition("=")
        if not sep:
            raise NetRolesError(f"--role は IF=external|internal|unused の形です: {item}")
        roles[name] = role
    return roles


def _cli_plan(env: Env, args) -> Plan:
    devices = discover(env)
    roles = _parse_roles(args.role) or default_roles(devices)
    by_name = {d.name: d for d in devices}
    wan = [n for n, r in roles.items() if r == EXTERNAL]
    uplink = Uplink()
    if len(wan) == 1 and wan[0] in by_name:
        if not by_name[wan[0]].wireless:
            uplink.mode = UPLINK_WIRED
        elif args.keep_current:
            uplink.mode = UPLINK_WIFI_KEEP
        elif args.ssid:
            uplink.mode, uplink.ssid = UPLINK_WIFI_NEW, args.ssid
            if getattr(args, "command", "") == "apply":
                if args.passphrase_stdin:
                    uplink.passphrase = sys.stdin.readline().rstrip("\r\n")
                else:
                    uplink.passphrase = getpass.getpass("パスフレーズ: ")
            else:
                uplink.passphrase = "x" * 8  # plan only: validated shape, never written
    return make_plan(env, devices, roles, uplink)


def main(argv: Optional[list[str]] = None, env: Optional[Env] = None) -> int:
    env = env or Env()
    parser = argparse.ArgumentParser(prog="netroles.py", description="Azazel field console: network roles")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="devices, default and current roles (JSON)")
    for name in ("plan", "apply"):
        p = sub.add_parser(name)
        p.add_argument("--role", action="append", metavar="IF=ROLE",
                       help="external, internal or unused; repeat per device (default: the proposal)")
        p.add_argument("--keep-current", action="store_true",
                       help="external Wi-Fi: keep NetworkManager's current station connection")
        p.add_argument("--ssid", help="external Wi-Fi: SSID (the passphrase is prompted for)")
        p.add_argument("--json", action="store_true", help="print the plan as JSON")
        if name == "apply":
            p.add_argument("--passphrase-stdin", action="store_true",
                           help="read the passphrase from one line of standard input")
            p.add_argument("--yes", action="store_true", help="apply without asking")
    sub.add_parser("confirm", help="keep the applied roles; stop the rollback timer")
    r = sub.add_parser("rollback", help="restore a backup (default: the pending one)")
    r.add_argument("backup", nargs="?")
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            print(json.dumps(overview(env), ensure_ascii=False, indent=1))
        elif args.command in ("plan", "apply"):
            plan = _cli_plan(env, args)
            if args.json:
                print(json.dumps(plan.public(env), ensure_ascii=False, indent=1))
            else:
                print(plan.text(env), end="")
            if plan.errors:
                return 2
            if args.command == "apply":
                if not args.yes:
                    answer = input(f"反映しますか？ {ROLLBACK_SECONDS} 秒以内に confirm しないと元に戻ります [y/N]: ")
                    if answer.strip().lower() not in ("y", "yes"):
                        print("反映しませんでした。")
                        return 1
                result = apply(env, plan)
                print(json.dumps(result, ensure_ascii=False, indent=1))
        elif args.command == "confirm":
            print(json.dumps(confirm(env), ensure_ascii=False, indent=1))
        elif args.command == "rollback":
            print(json.dumps(rollback(env, args.backup), ensure_ascii=False, indent=1))
    except NetRolesError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
