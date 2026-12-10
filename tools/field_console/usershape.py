#!/usr/bin/env python3
"""Field console: users on the protected LAN, their roles and bandwidth.

The operator names each device that joined the LAN (wired or the AP) and
gives it a role; each role has a download and an upload ceiling. This is
standing network configuration set by a person, like the network roles: it
is not an incident response and decides nothing on its own. Azazel-Edge
remains the only authority that restricts a source because of what it did.

  download (to the device): htb on br0, one class per role, matched by the
      device's current address (from the DHCP leases)
  upload (from the device): nft table inet azazel_users marks forwarded
      packets per role (skb mark 0x101..; never the ct mark, which Edge
      reserves); htb classes on the upstream egress pick them up. The decoy
      loop's classes there (1:10, 1:20) are left as they are.

A device is kept by its MAC address in the configuration file. The console
and the API only ever see an opaque id derived from it. `reconcile` runs from
a timer: when a lease moves a device to another address, the rules follow.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Optional

CONFIG = Path("/etc/azazel/field-console/users.json")
LEASES = Path("/var/lib/misc/dnsmasq.leases")
LAST_PLAN = Path("/run/azazel-field-console/usershape.sha256")
LAN = "br0"
SCHEMA = "azazel-field-console/users/v1"
LINE_RATE_KBIT = 1_000_000
MARK_BASE = 0x100
NAME_MAX = 32

DEFAULT_ROLES = [
    {"id": "admin", "name": "管理者", "down_kbit": 0, "up_kbit": 0},
    {"id": "operator", "name": "運用者", "down_kbit": 20000, "up_kbit": 10000},
    {"id": "user", "name": "利用者", "down_kbit": 5000, "up_kbit": 2000},
    {"id": "guest", "name": "ゲスト", "down_kbit": 1000, "up_kbit": 512},
    {"id": "restricted", "name": "制限", "down_kbit": 128, "up_kbit": 64},
]
#: Where a device nobody has registered lands.
DEFAULT_ROLE = "user"
ROLE_IDS = [r["id"] for r in DEFAULT_ROLES]

_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_IPV4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


class Refused(ValueError):
    """A request the console answers with a reason in Japanese."""


def device_id(mac: str) -> str:
    return hashlib.sha256(("azazel-user:" + mac.lower()).encode()).hexdigest()[:12]


def _clean_name(value) -> str:
    if not isinstance(value, str):
        raise Refused("名前は文字で入れてください。")
    value = value.strip()
    if len(value) > NAME_MAX or any(ord(c) < 32 or c in '<>"\\' for c in value):
        raise Refused(f"名前は {NAME_MAX} 文字までで、記号 < > \" \\ は使えません。")
    return value


def _rate(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= LINE_RATE_KBIT:
        raise Refused("帯域は 0（制限なし）から 1000000 kbit/s までの整数です。")
    if 0 < value < 32:
        raise Refused("帯域は 32 kbit/s 以上にしてください（0 は制限なし）。")
    return value


def load(path: Path = CONFIG) -> dict:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    roles = {r["id"]: dict(r) for r in DEFAULT_ROLES}
    for r in raw.get("roles", []) if isinstance(raw.get("roles"), list) else []:
        if isinstance(r, dict) and r.get("id") in roles:
            try:
                roles[r["id"]].update(name=_clean_name(r.get("name", roles[r["id"]]["name"])) or roles[r["id"]]["name"],
                                      down_kbit=_rate(r.get("down_kbit")), up_kbit=_rate(r.get("up_kbit")))
            except Refused:
                pass
    users = {}
    for mac, u in (raw.get("users") or {}).items() if isinstance(raw.get("users"), dict) else []:
        if _MAC.match(str(mac).lower()) and isinstance(u, dict) and u.get("role") in roles:
            try:
                users[mac.lower()] = {"name": _clean_name(u.get("name", "")), "role": u["role"]}
            except Refused:
                pass
    default = raw.get("default_role") if raw.get("default_role") in roles else DEFAULT_ROLE
    return {"schema": SCHEMA, "roles": [roles[i] for i in ROLE_IDS], "users": users, "default_role": default}


def save(config: dict, path: Path = CONFIG) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".users-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def leases(path: Path = LEASES) -> dict[str, tuple[str, Optional[str]]]:
    """MAC -> (address, host name) from dnsmasq's lease file."""
    found = {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return found
    for line in lines:
        parts = line.split()
        if len(parts) >= 4 and _MAC.match(parts[1].lower()) and _IPV4.match(parts[2]):
            found[parts[1].lower()] = (parts[2], None if parts[3] == "*" else parts[3][:64])
    return found


def view(config: dict, lease_map: dict, stations: Optional[dict] = None) -> dict:
    """What the console shows: roles and devices, keyed by the opaque id."""
    stations = stations or {}
    roles = {r["id"]: r for r in config["roles"]}
    devices = []
    for mac in sorted(set(lease_map) | set(config["users"])):
        address, host = lease_map.get(mac, (None, None))
        user = config["users"].get(mac)
        role = user["role"] if user else config["default_role"]
        st = stations.get(mac) or {}
        devices.append({
            "id": device_id(mac), "name": user["name"] if user else "", "registered": user is not None,
            "host": host, "address": address, "present": mac in lease_map,
            "link": "wifi" if mac in stations else "wired_or_unknown",
            "signal_dbm": st.get("signal_dbm"), "role": role, "role_name": roles[role]["name"],
        })
    devices.sort(key=lambda d: (not d["present"], ROLE_IDS.index(d["role"]), d["name"] or d["host"] or ""))
    return {"roles": config["roles"], "default_role": config["default_role"], "devices": devices}


def update(config: dict, lease_map: dict, request: dict) -> dict:
    """Apply one console request to the configuration (not yet to the network)."""
    action = request.get("action")
    roles = {r["id"]: r for r in config["roles"]}
    if action == "set_user":
        target = request.get("id")
        macs = [m for m in set(lease_map) | set(config["users"]) if device_id(m) == target]
        if len(macs) != 1:
            raise Refused("その端末が見つかりません。画面を読み直してください。")
        role = request.get("role")
        if role not in roles:
            raise Refused("ロールを選んでください。")
        config["users"][macs[0]] = {"name": _clean_name(request.get("name", "")), "role": role}
    elif action == "forget_user":
        macs = [m for m in config["users"] if device_id(m) == request.get("id")]
        for mac in macs:
            del config["users"][mac]
    elif action == "set_role":
        role = roles.get(request.get("id"))
        if role is None:
            raise Refused("そのロールはありません。")
        name = _clean_name(request.get("name", role["name"])) or role["name"]
        role.update(name=name, down_kbit=_rate(request.get("down_kbit")), up_kbit=_rate(request.get("up_kbit")))
    elif action == "set_default_role":
        if request.get("role") not in roles:
            raise Refused("ロールを選んでください。")
        config["default_role"] = request["role"]
    else:
        raise Refused("この操作はできません。")
    return config


def _kbit(value: int) -> str:
    return f"{value or LINE_RATE_KBIT}kbit"


def wan_interface(run: Callable = None) -> Optional[str]:
    out = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True,
                         timeout=5).stdout if run is None else run(["ip", "-4", "route", "show", "default"])
    m = re.search(r"\bdev (\S+)", out or "")
    return m.group(1) if m else None


def plan(config: dict, lease_map: dict, wan: Optional[str]) -> dict:
    """The tc and nft commands for the current addresses; pure."""
    index = {r["id"]: i for i, r in enumerate(config["roles"])}
    by_role: dict[str, list[str]] = {r["id"]: [] for r in config["roles"]}
    for mac, (address, _) in sorted(lease_map.items()):
        user = config["users"].get(mac)
        by_role[user["role"] if user else config["default_role"]].append(address)
    default_minor = 10 + index[config["default_role"]]
    tc = [["tc", "qdisc", "replace", "dev", LAN, "root", "handle", "1:", "htb", "default", str(default_minor)],
          ["tc", "class", "replace", "dev", LAN, "parent", "1:", "classid", "1:1", "htb",
           "rate", _kbit(0), "ceil", _kbit(0)]]
    for role in config["roles"]:
        minor = 10 + index[role["id"]]
        rate = _kbit(role["down_kbit"])
        tc += [["tc", "class", "replace", "dev", LAN, "parent", "1:1", "classid", f"1:{minor}", "htb",
                "rate", rate, "ceil", rate, "prio", str(index[role["id"]])],
               ["tc", "qdisc", "replace", "dev", LAN, "parent", f"1:{minor}", "handle", f"{minor}:", "fq_codel"]]
    prio = 10
    for role in config["roles"]:
        for address in by_role[role["id"]]:
            tc.append(["tc", "filter", "add", "dev", LAN, "parent", "1:", "protocol", "ip", "prio", str(prio),
                       "u32", "match", "ip", "dst", f"{address}/32", "flowid", f"1:{10 + index[role['id']]}"])
    nft = ["table inet azazel_users", "delete table inet azazel_users", "table inet azazel_users {"]
    for role in config["roles"]:
        addresses = by_role[role["id"]]
        elements = f" elements = {{ {', '.join(addresses)} }};" if addresses else ""
        nft.append(f"\tset r_{role['id']} {{ type ipv4_addr;{elements} }}")
    nft += ["\tchain forward {", "\t\ttype filter hook forward priority mangle; policy accept;"]
    if wan:
        for role in config["roles"]:
            nft.append(f'\t\tiifname "{LAN}" oifname "{wan}" ip saddr @r_{role["id"]} '
                       f'meta mark set {MARK_BASE + 1 + index[role["id"]]:#x}')
        nft.append(f'\t\tiifname "{LAN}" oifname "{wan}" meta mark 0 '
                   f'meta mark set {MARK_BASE + 1 + index[config["default_role"]]:#x}')
    nft += ["\t}", "}"]
    wan_tc = []
    if wan:
        for role in config["roles"]:
            minor = 40 + index[role["id"]]
            rate = _kbit(role["up_kbit"])
            wan_tc += [["tc", "class", "replace", "dev", wan, "parent", "1:", "classid", f"1:{minor}", "htb",
                        "rate", rate, "ceil", rate, "prio", str(index[role["id"]])],
                       ["tc", "qdisc", "replace", "dev", wan, "parent", f"1:{minor}", "handle", f"{minor}:", "fq_codel"],
                       ["tc", "filter", "replace", "dev", wan, "parent", "1:", "protocol", "ip", "prio",
                        str(2 + index[role["id"]]), "handle", f"{MARK_BASE + 1 + index[role['id']]:#x}", "fw",
                        "flowid", f"1:{minor}"]]
    return {"tc": tc, "nft": "\n".join(nft) + "\n", "wan_tc": wan_tc, "wan": wan}


def _digest(p: dict) -> str:
    return hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()


def apply(p: dict, run: Callable = None) -> list[str]:
    """Run the plan. Returns error lines (empty when everything applied)."""
    def default_run(argv, stdin=None):
        done = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=15)
        return done.returncode, (done.stdout if "show" in argv else done.stderr).strip()
    run = run or default_run
    errors = []
    rc, err = run(["tc", "qdisc", "del", "dev", LAN, "root"])
    for argv in p["tc"]:
        rc, err = run(argv)
        if rc != 0:
            errors.append(" ".join(argv[:6]) + ": " + err[:160])
    rc, err = run(["nft", "-f", "-"], p["nft"])
    if rc != 0:
        errors.append("nft: " + err[:200])
    if p["wan"]:
        rc, out = run(["tc", "qdisc", "show", "dev", p["wan"], "root"])
        if "htb 1:" not in (out or ""):
            # The decoy loop's setup normally made this root; make the same one.
            run(["tc", "qdisc", "replace", "dev", p["wan"], "root", "handle", "1:", "htb", "default", "10"])
            run(["tc", "class", "replace", "dev", p["wan"], "parent", "1:", "classid", "1:10", "htb",
                 "rate", "1gbit"])
        for argv in p["wan_tc"]:
            rc, err = run(argv)
            if rc != 0:
                errors.append(" ".join(argv[:6]) + ": " + err[:160])
    return errors


def _in_place(p: dict) -> bool:
    """The classes are still there (another setup may have replaced a root)."""
    def classes(dev):
        return subprocess.run(["tc", "class", "show", "dev", dev], capture_output=True, text=True,
                              timeout=5).stdout
    if "1:10 parent 1:1" not in classes(LAN):
        return False
    return not p["wan"] or "class htb 1:40 " in classes(p["wan"])


def reconcile(force: bool = False, config_path: Path = CONFIG) -> int:
    config = load(config_path)
    lease_map = leases()
    p = plan(config, lease_map, wan_interface())
    digest = _digest(p)
    try:
        if not force and LAST_PLAN.read_text().strip() == digest and _in_place(p):
            return 0
    except OSError:
        pass
    errors = apply(p)
    if errors:
        for e in errors:
            print("usershape: " + e, file=sys.stderr)
        return 1
    LAST_PLAN.parent.mkdir(parents=True, exist_ok=True)
    LAST_PLAN.write_text(digest)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Field console: per-role bandwidth for LAN users")
    sub = parser.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("reconcile", help="apply when the addresses or settings changed")
    r.add_argument("--force", action="store_true")
    sub.add_parser("show", help="print the console view as JSON")
    args = parser.parse_args(argv)
    if args.cmd == "reconcile":
        return reconcile(force=args.force)
    print(json.dumps(view(load(), leases()), ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
