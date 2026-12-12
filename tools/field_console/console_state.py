"""Live state for the field console's linked-loop view.

Every value comes from a source on the host: systemd, `azazel-nexus status
--json`, Ollama on loopback, the explainer's snapshots and the M.I.O.
prototype's advice files. A missing or unreadable source becomes 「不明」
(None in JSON); nothing is inferred beyond what the source says.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Optional

UNITS = (
    "azazel-auditd-loop", "azazel-edge-intaked", "azazel-incident-explaind",
    "azazel-knowledge-lited", "azazel-mio-entryd", "azazel-debian-gateway",
    "azazel-debian-gateway-ap", "azazel-debian-gateway-dns",
    "azazel-gateway-observation-watch", "azazel-edge-gateway", "ollama",
    "azazel-mio-advise-watch", "azazel-lure",
    "azazel-wan-suricata", "azazel-edge-enforce", "azazel-lure-decoy", "azazel-field-console",
    "azazel-edge-gateway-source",
)
#: The prototype deception loop (tools/edge_decoy): upstream Suricata -> Edge
#: (enforcing, redirects with expiring leases) -> relay -> decoy namespace.
DECEPTION_UNITS = ("azazel-wan-suricata", "azazel-edge-enforce", "azazel-lure-decoy")
EDGE_ENFORCE_EVENTS = "/var/lib/azazel-edge-enforce/events.jsonl"
DECOY_EVIDENCE = "/run/azazel-edge/decoy-separation.json"
#: The lure (tools/lure): its own summary function, loaded from where it is installed.
LURE_MODULE = "/opt/azazel-lure/lure.py"
NEXUS_CLI = "/opt/azazel-nexus/venv/bin/azazel-nexus"
OLLAMA = "http://127.0.0.1:11434"
ADVICE_DIR = "/var/lib/azazel/field-console/advice"
ADVICE_SCHEMA_V2 = "azazel-field-console/mio-advice/v2"
INCIDENT_DIR = "/var/lib/azazel/run/incident-explain-status"
MAX_JSON_BYTES = 512 * 1024
UNKNOWN = None

#: The loop as the console draws it, in order, then Deception beside it.
#: `units` decide whether a node counts as active; `extra` are shown only.
NODES = (
    {"key": "upstream", "name": "上流", "kicker": "外側", "units": ()},
    {"key": "edge", "name": "Edge ゲートウェイ（観測）", "kicker": "観測",
     "units": ("azazel-debian-gateway", "azazel-edge-gateway"),
     "extra": ("azazel-debian-gateway-ap", "azazel-debian-gateway-dns",
               "azazel-gateway-observation-watch")},
    {"key": "intake", "name": "取り込み", "kicker": "受信", "units": ("azazel-edge-intaked",)},
    {"key": "explain", "name": "説明", "kicker": "説明", "units": ("azazel-incident-explaind",)},
    {"key": "knowledge", "name": "Knowledge Lite", "kicker": "参照",
     "units": ("azazel-knowledge-lited",)},
    {"key": "mio", "name": "M.I.O. 助言", "kicker": "助言", "units": ("azazel-mio-entryd",),
     "extra": ("ollama",)},
    {"key": "audit", "name": "監査", "kicker": "記録", "units": ("azazel-auditd-loop",)},
)


def _run(argv: list[str], timeout: float) -> tuple[int, str]:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, type(exc).__name__
    return done.returncode, done.stdout


def dig(value: Any, *path, default=UNKNOWN):
    """value[path...] when every step exists, else default."""
    for step in path:
        if isinstance(value, dict) and step in value:
            value = value[step]
        elif isinstance(value, list) and isinstance(step, int) and -len(value) <= step < len(value):
            value = value[step]
        else:
            return default
    return value


def _bytes(value: Optional[str]) -> Optional[int]:
    """systemd's numbers; "[not set]", "infinity" and the like are None."""
    return int(value) if value and value.isdigit() and int(value) < 2**63 else None


#: Services the console may restart for the operator: the ones this prototype
#: adds, and the model host. The product's governed units are never started or
#: restarted from here (activation alone admits them; use 守りを組み直す).
RESTARTABLE = ("ollama", "azazel-wan-suricata", "azazel-edge-enforce", "azazel-lure-decoy",
               "azazel-mio-advise-watch", "azazel-field-console")


def restart_service(unit: str, run=_run) -> dict:
    if unit not in RESTARTABLE:
        return {"ok": False, "error": "この画面から再起動できるサービスではありません。"}
    if unit == "azazel-field-console":
        # Answer first; the restart lands a moment later.
        rc, _ = run(["systemd-run", "--on-active=2", "--unit=azazel-field-console-restart", "--collect",
                     "/bin/systemctl", "restart", "azazel-field-console.service"], 10.0)
    else:
        rc, _ = run(["systemctl", "restart", "--no-block", unit + ".service"], 10.0)
    return {"ok": rc == 0, "unit": unit} if rc == 0 else {"ok": False, "error": "再起動を頼めませんでした。"}


def units(run=_run) -> dict[str, dict]:
    """ActiveState/SubState for each unit, from one `systemctl show`."""
    names = [u if "." in u else u + ".service" for u in UNITS]
    rc, out = run(["systemctl", "show", "-p", "Id,ActiveState,SubState,LoadState,MemoryCurrent,MemoryMax,NRestarts",
                   *names], 10.0)
    found: dict[str, dict] = {u: {"active": UNKNOWN, "sub": UNKNOWN, "load": UNKNOWN} for u in UNITS}
    if rc != 0:
        return found
    for block, unit in zip(out.split("\n\n"), UNITS):
        fields = dict(line.split("=", 1) for line in block.strip().splitlines() if "=" in line)
        found[unit] = {"active": fields.get("ActiveState") or UNKNOWN,
                       "sub": fields.get("SubState") or UNKNOWN,
                       "load": fields.get("LoadState") or UNKNOWN,
                       "memory": _bytes(fields.get("MemoryCurrent")),
                       "memory_max": _bytes(fields.get("MemoryMax")),
                       "restarts": _bytes(fields.get("NRestarts"))}
    return found


def nexus_status(run=_run) -> Optional[dict]:
    rc, out = run([NEXUS_CLI, "status", "--json"], 30.0)
    if not out:
        return None
    try:
        value = json.loads(out)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _no_proxy_opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ollama(opener=None) -> dict:
    opener = opener or _no_proxy_opener()
    result: dict[str, Any] = {"reachable": False, "models": [], "loaded": []}
    for path, key in (("/api/tags", "models"), ("/api/ps", "loaded")):
        try:
            with opener.open(OLLAMA + path, timeout=2.0) as response:
                value = json.loads(response.read(MAX_JSON_BYTES))
        except (OSError, ValueError):
            continue
        result["reachable"] = True
        result[key] = sorted(str(m.get("name")) for m in (value.get("models") or [])
                             if isinstance(m, dict) and m.get("name"))
    return result


def _read_json(path: Path) -> Optional[Any]:
    try:
        if path.stat().st_size > MAX_JSON_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def latest_advice(directory: str = ADVICE_DIR) -> Optional[dict]:
    """The newest advice record written by the M.I.O. prototype, if any.

    Advice on a real incident wins; the demo subdirectory is read only when
    there is none, and its records keep their demo label.
    """
    record = _newest_advice(Path(directory))
    if record is None:
        record = _newest_advice(Path(directory) / "demo")
    return translate_advice(record) if record else record


#: M.I.O.'s fixed sentences in Japanese (owner, 2026-12-10: the advice must be
#: readable on site). Display only: the record keeps M.I.O.'s English as written.
MIO_JA_FILE = Path(__file__).resolve().parent / "mio_ja.json"
_EDGE_WOULD = re.compile(r"^Edge would (\S+) \(Edge's own decision; Nexus does not know whether it was carried out\)$")
_EDGE_VERBS = {"notify": "通知する", "block": "遮断する", "throttle": "絞る", "redirect": "おとりへ誘導する",
               "observe": "観測を続ける", "allow": "通す", "isolate": "隔離する"}


def _mio_ja() -> dict:
    try:
        value = json.loads(MIO_JA_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def ja_sentence(text: str, table: dict) -> tuple[str, bool]:
    """(Japanese, True) when the sentence is known, else (the original, False)."""
    if text in table:
        return table[text], True
    m = _EDGE_WOULD.match(text)
    if m:
        verb = _EDGE_VERBS.get(m.group(1), m.group(1))
        return f"Edge の判断は「{verb}」です（Edge 自身の判断で、実行されたかは Nexus にはわかりません）", True
    return text, False


def translate_advice(record: dict) -> dict:
    table = _mio_ja()
    if not table or not isinstance(record, dict):
        return record
    untranslated = 0

    def tr(value):
        nonlocal untranslated
        out, known = ja_sentence(value, table)
        untranslated += 0 if known else 1
        return out

    ja = {}
    if isinstance(record.get("hypotheses"), list):
        ja["hypotheses"] = [tr(h.get("statement", "")) for h in record["hypotheses"] if isinstance(h, dict)]
    for key in ("evidence_gaps", "recommendations"):
        if isinstance(record.get(key), list):
            ja[key] = [tr(v) for v in record[key] if isinstance(v, str)]
    text = record.get("text")
    if isinstance(text, str) and text:
        lines = []
        for line in text.splitlines():
            # "- [slot_id] sentence": the slot id is for analysts; the reader gets the sentence.
            m = re.match(r"^- (?:\[[^\]]+\] )?(.+)$", line)
            if m:
                lines.append("- " + tr(m.group(1)))
            else:
                lines.append(line)
        ja["text"] = "\n".join(lines)
    ja["untranslated"] = untranslated
    return {**record, "ja": ja}


def _str(record: dict, *keys: str) -> str:
    for key in keys:
        value = record.get(key)
        if isinstance(value, str):
            return value
    return UNKNOWN


def _strs(value, limit: int, size: int = 360) -> list:
    """At most `limit` strings of at most `size` characters; anything else dropped."""
    if not isinstance(value, list):
        return []
    return [v[:size] for v in value if isinstance(v, str) and v][:limit]


def _word(value, allowed) -> Optional[str]:
    return value if isinstance(value, str) and value in allowed else None


ROUTES = ("local", "external", "none")


def _advice_v2(record: dict) -> dict:
    """The fields of an `azazel-field-console/mio-advice/v2` record the console shows."""
    route = record.get("route") if isinstance(record.get("route"), dict) else {}
    outcome = record.get("mio_outcome") if isinstance(record.get("mio_outcome"), dict) else {}
    hypotheses = []
    for h in record.get("hypotheses") or []:
        if isinstance(h, dict) and isinstance(h.get("statement"), str):
            hypotheses.append({"statement": h["statement"][:360],
                               "alternative": h.get("alternative") if isinstance(h.get("alternative"), str) else "",
                               "verification": h.get("verification") if isinstance(h.get("verification"), str) else ""})
    values = [v for v in record.get("unverified_values") or []
              if isinstance(v, dict) and v.get("kind") in ("port", "address") and isinstance(v.get("value"), str)]
    return {
        "version": 2,
        "route_requested": _word(route.get("requested"), ROUTES),
        "route_used": _word(route.get("used"), ROUTES) or "none",
        "route_refusal": route.get("refusal") if isinstance(route.get("refusal"), str) else None,
        "mio_state": outcome.get("state") if isinstance(outcome.get("state"), str) else UNKNOWN,
        "generation_method": outcome.get("generation_method") if isinstance(outcome.get("generation_method"), str) else UNKNOWN,
        "model_not_available": outcome.get("model_not_available") is True,
        "fallback_reason": outcome.get("fallback_reason") if isinstance(outcome.get("fallback_reason"), str) else None,
        "hypotheses": hypotheses[:4],
        "evidence_gaps": _strs(record.get("evidence_gaps"), 12, 160),
        "recommendations": _strs(record.get("recommendations"), 6),
        "edge": {k: v for k, v in (record.get("edge") or {}).items()
                 if k in ("kind", "result", "redirects_applied", "original_port", "decoy_port", "lease_s",
                          "decoy_contacts", "decoy_login_attempts", "decoy_web_requests")
                 and (isinstance(v, int) or (isinstance(v, str) and len(v) < 40))} or None
        if isinstance(record.get("edge"), dict) else None,
        "knowledge": [{k: str(x.get(k) or "")[:200] for k in ("technique_id", "name", "summary", "citation", "freshness")}
                      for x in (record.get("knowledge") or [])[:8] if isinstance(x, dict)],
        "unverified": [{"kind": v["kind"], "value": v["value"][:64]} for v in values[:16]],
    }


def _newest_advice(directory: Path) -> Optional[dict]:
    try:
        files = [p for p in directory.iterdir() if p.suffix == ".json" and p.is_file()]
    except OSError:
        return None
    for path in sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)[:5]:
        record = _read_json(path)
        if not isinstance(record, dict):
            continue
        text = record.get("advice_text")
        incident = record.get("incident_id")
        shown = {
            "file": path.name,
            "state": _str(record, "state"),
            "model": _str(record, "model"),
            "generated_at": _str(record, "created_at", "generated_at"),
            "incident_id": incident if isinstance(incident, str) else dig(record, "incident_ref", "incident_id"),
            "label": _str(record, "label"),
            "demo": record.get("input") == "demo",
            "grounded_techniques": [t for t in record.get("grounded_techniques") or [] if isinstance(t, str)][:8],
            "unverified_values": len(record.get("unverified_values") or []),
            "text": text[:6000] if isinstance(text, str) else "",
            "truncated": bool(record.get("truncated")),
            "reason": _str(record, "reason"),
            "knowledge_state": _str(record, "knowledge_state"),
            "version": 1,
        }
        if record.get("schema") == ADVICE_SCHEMA_V2:
            shown.update(_advice_v2(record))
        return shown
    return None


def incidents(directory: str = INCIDENT_DIR) -> dict:
    recent = _read_json(Path(directory) / "recent.json")
    status = _read_json(Path(directory) / "status.json")
    rows = []
    for row in dig(recent, "incidents", default=[]) or []:
        if not isinstance(row, dict):
            continue
        rows.append({k: row.get(k) for k in ("incident_id", "state", "count", "most_severe",
                                             "edge_would", "last_seen")
                     if isinstance(row.get(k), (str, int, float))})
    counts = {}
    if isinstance(status, dict):
        counts = {k: status.get(k) for k in ("explained", "refused", "pending", "cursor_lag",
                                             "last_explained_at", "written_at")
                  if isinstance(status.get(k), (int, float, str))}
    return {"recent_readable": recent is not None, "status_readable": status is not None,
            "rows": rows[:20], "counts": counts}


def _audit(status: Optional[dict]) -> dict:
    for entry in dig(status, "sections", "health", default=[]) or []:
        if isinstance(entry, dict) and entry.get("subject") == "audit":
            return {"status": entry.get("status"),
                    "chain_verified": dig(entry, "capacity", "chain_verified")}
    return {"status": UNKNOWN, "chain_verified": UNKNOWN}


def summarize_status(status: Optional[dict]) -> dict:
    s = dig(status, "sections", default={}) or {}
    return {
        "readable": status is not None,
        "as_of": dig(status, "as_of"),
        "knowledge": {"readiness": dig(s, "knowledge_lite", "readiness", "word"),
                      "static_count": dig(s, "knowledge_lite", "bundle", "static_count"),
                      "status": dig(s, "knowledge_status", "status")},
        "mio": {"ceiling": dig(s, "mio_status", "snapshot", "ceiling"),
                "status": dig(s, "mio_status", "status")},
        "gateway_observation": {"status": dig(s, "gateway_observation", "status"),
                                "reason_code": dig(s, "gateway_observation", "reason_code")},
        "observation": {"status": dig(s, "observation", "status"),
                        "reason_code": dig(s, "observation", "reason_code")},
        "explainer": {"explained": dig(s, "edge_loop", "explainer", "snapshot", "explained"),
                      "pending": dig(s, "edge_loop", "explainer", "snapshot", "pending")},
        "audit": _audit(status),
        "enforcement": {"ready": dig(s, "enforcement", "enforcement_ready"),
                        "observe_only": dig(s, "enforcement", "observe_only"),
                        "reason_code": dig(s, "enforcement", "reason_code")},
    }


def _default_route(proc_route: str = "/proc/net/route") -> Optional[str]:
    """The default-route interface; "" when there is none, None when unreadable."""
    try:
        lines = Path(proc_route).read_text(encoding="utf-8").splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        cols = line.split()
        if len(cols) >= 2 and cols[1] == "00000000":
            return cols[0]
    return ""


def _all_active(unit_state: dict, names) -> Optional[bool]:
    words = [unit_state.get(n, {}).get("active") for n in names]
    if any(w is None for w in words):
        return None
    return all(w == "active" for w in words)


def loop_light(run=_run, opener=None) -> dict:
    """What the dashboard's loop picture needs beyond the status read model:
    unit states (one `systemctl show`), the default route and Ollama. Cheap
    enough for the dashboard's 5-second poll; never runs `status --json`."""
    route = _default_route()
    unit_state = units(run)
    return {"units": unit_state, "default_route_interface": route,
            "default_route_known": route is not None, "ollama": ollama(opener),
            "lure": lure_light(), "deception": deception_light(run, unit_state), "ap": ap_light(run)}


HOSTAPD_CONF = "/etc/hostapd/azazel-gateway.conf"
DNSMASQ_LEASES = "/var/lib/misc/dnsmasq.leases"
AP_UNIT = "azazel-debian-gateway-ap"
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.I)


def _hostapd(path: str) -> dict:
    conf = {}
    try:
        for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
            key, sep, value = raw.strip().partition("=")
            if sep and key in ("interface", "ssid", "channel", "hw_mode", "wpa", "wpa_key_mgmt", "max_num_sta"):
                conf[key] = value
    except OSError:
        return {}
    return conf


def _security(conf: dict) -> str:
    mgmt = conf.get("wpa_key_mgmt", "")
    if "SAE" in mgmt:
        return "WPA3" + ("/WPA2" if "WPA-PSK" in mgmt else "")
    if conf.get("wpa") in ("2", "3") or "WPA-PSK" in mgmt:
        return "WPA2"
    return "暗号化なし" if conf else "不明"


def _leases(path: str) -> dict:
    """MAC -> (address, host name). MACs stay inside this function's caller."""
    out = {}
    try:
        for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
            parts = raw.split()
            if len(parts) >= 4:
                out[parts[1].lower()] = (parts[2], None if parts[3] == "*" else parts[3][:40])
    except OSError:
        pass
    return out


def ap_light(run=_run, conf_path: str = HOSTAPD_CONF, leases_path: str = DNSMASQ_LEASES) -> dict:
    """The Wi-Fi access point as the NOC sees it: the radio, the security and
    who is connected (address, name, signal; never a MAC address, never the
    passphrase)."""
    conf = _hostapd(conf_path)
    ap = conf.get("interface")
    if not ap:
        return {"state": "not_configured"}
    rc, info = run(["iw", "dev", ap, "info"], 3)
    if rc != 0:
        return {"state": "unreadable", "interface": ap}
    ssid = re.search(r"^\s*ssid (.+)$", info, re.M)
    kind = re.search(r"^\s*type (\S+)", info, re.M)
    chan = re.search(r"channel (\d+) \((\d+) MHz\)(?:, width: (\d+) MHz)?", info)
    power = re.search(r"txpower ([\d.]+) dBm", info)
    leases = _leases(leases_path)
    rc, dump = run(["iw", "dev", ap, "station", "dump"], 3)
    stations = []
    if rc == 0:
        for block in re.split(r"^Station ", dump, flags=re.M)[1:]:
            mac = (_MAC.match(block) or [None])[0]
            def num(pattern):
                m = re.search(pattern, block)
                return int(m.group(1)) if m else None
            address, name = leases.get((mac or "").lower(), (None, None))
            stations.append({"address": address, "name": name,
                             "signal_dbm": num(r"signal:\s*(-?\d+)"),
                             "connected_s": num(r"connected time:\s*(\d+)"),
                             "inactive_ms": num(r"inactive time:\s*(\d+)"),
                             "rx_bytes": num(r"rx bytes:\s*(\d+)"), "tx_bytes": num(r"tx bytes:\s*(\d+)")})
    return {"state": "read", "interface": ap, "mode": kind.group(1) if kind else None,
            "ssid": ssid.group(1) if ssid else conf.get("ssid"),
            "channel": int(chan.group(1)) if chan else None, "freq_mhz": int(chan.group(2)) if chan else None,
            "width_mhz": int(chan.group(3)) if chan and chan.group(3) else None,
            "txpower_dbm": float(power.group(1)) if power else None,
            "security": _security(conf), "max_clients": conf.get("max_num_sta"),
            "stations": stations, "stations_readable": rc == 0, "leases": len(leases)}


def users_light(run=_run, conf_path: str = HOSTAPD_CONF) -> dict:
    """LAN users, roles and bandwidth (tools/field_console/usershape.py).
    MAC addresses stay inside; the console gets opaque ids."""
    import usershape
    stations = {}
    ap = _hostapd(conf_path).get("interface")
    if ap:
        rc, dump = run(["iw", "dev", ap, "station", "dump"], 3)
        if rc == 0:
            for block in re.split(r"^Station ", dump, flags=re.M)[1:]:
                mac = (_MAC.match(block) or [None])[0]
                sig = re.search(r"signal:\s*(-?\d+)", block)
                if mac:
                    stations[mac.lower()] = {"signal_dbm": int(sig.group(1)) if sig else None}
    config = usershape.load()
    view = usershape.view(config, usershape.leases(), stations)
    wan = usershape.wan_interface()
    # A lease outlives the device: a device counts as here when the AP sees it
    # or the LAN has a live neighbour entry for its address.
    rc, out = run(["ip", "-j", "neigh", "show", "dev", "br0"], 3)
    try:
        live = {n.get("dst") for n in json.loads(out) if not set(n.get("state") or []) & {"FAILED", "INCOMPLETE"}} \
            if rc == 0 else None
    except ValueError:
        live = None
    if live is not None:
        for d in view.get("devices") or []:
            if d.get("present") and d.get("link") != "wifi" and d.get("address") not in live:
                d["present"] = False
    view["measured"] = usershape.measure(config, wan)
    view["upstream"] = wan
    return view


def ap_join(conf_path: str = HOSTAPD_CONF) -> dict:
    """What a phone needs to join the access point: the SSID, the passphrase
    and a QR code of both. Only on an explicit request from the console (a POST
    with the console token); never part of a poll, never logged. A PSK file that
    holds only the derived 64-hex key has no passphrase to show."""
    import base64
    import qr
    conf = {}
    try:
        for raw in Path(conf_path).read_text(encoding="utf-8", errors="replace").splitlines():
            key, sep, value = raw.strip().partition("=")
            if sep:
                conf[key] = value
    except OSError:
        return {"state": "not_configured"}
    ssid = conf.get("ssid")
    passphrase = conf.get("wpa_passphrase")
    if passphrase is None and conf.get("wpa_psk_file"):
        try:
            for raw in Path(conf["wpa_psk_file"]).read_text(encoding="utf-8", errors="replace").splitlines():
                parts = raw.strip().split(None, 1)
                if len(parts) == 2 and parts[0] == "00:00:00:00:00:00":
                    passphrase = parts[1]
                    break
        except OSError:
            return {"state": "unreadable", "ssid": ssid}
    if not ssid:
        return {"state": "not_configured"}
    if passphrase is None:
        return {"state": "no_passphrase", "ssid": ssid}
    if re.fullmatch(r"[0-9a-fA-F]{64}", passphrase):
        return {"state": "key_only", "ssid": ssid}
    svg = qr.svg(qr.wifi_payload(ssid, passphrase))
    return {"state": "read", "ssid": ssid, "passphrase": passphrase,
            "qr": "data:image/svg+xml;base64," + base64.b64encode(svg.encode("utf-8")).decode("ascii")}


def _tail_lines(path: str, limit_bytes: int = 512 * 1024) -> list[str]:
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - limit_bytes))
            data = f.read()
    except OSError:
        return []
    lines = data.decode("utf-8", errors="replace").splitlines()
    return lines[1:] if size > limit_bytes else lines


def edge_decisions(path: str = EDGE_ENFORCE_EVENTS, now: Optional[float] = None) -> dict:
    """What the enforcing Edge decided about upstream alerts, newest first.
    Nexus reads Edge's own record; it decides and applies nothing."""
    now = time.time() if now is None else now
    rows = []
    for line in _tail_lines(path):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        n, e = d.get("normalized") or {}, d.get("enforcement") or {}
        if not n or not e:
            continue
        meta = e.get("metadata") or {}
        at = n.get("ingest_epoch")
        rows.append({
            "at": at, "src": n.get("src_ip"), "port": n.get("target_port"),
            "signature": n.get("attack_type"), "sid": n.get("sid"), "severity": n.get("severity"),
            "action": e.get("selected_action"), "result": e.get("result"),
            "reason": e.get("policy_reason"), "decoy_port": meta.get("selected_decoy_port"),
            "due": meta.get("release_due_epoch"), "token": meta.get("release_owner_token"),
            "errors": [str(x)[:160] for x in (e.get("errors") or [])][:3],
        })
    day = [r for r in rows if isinstance(r["at"], (int, float)) and now - r["at"] < 86400]
    return {
        "alerts_24h": len(day),
        "redirects_24h": sum(1 for r in day if r["action"] == "redirect" and r["result"] == "applied"),
        "recent": rows[-12:][::-1],
    }


def active_redirects(run=_run, decisions=None, now: Optional[float] = None) -> list[dict]:
    """Edge's redirect rules in force now (read from nftables, never changed)."""
    now = time.time() if now is None else now
    rc, out = run(["nft", "-j", "list", "chain", "inet", "azazel_edge", "prerouting"], 5.0)
    if rc != 0:
        return []
    try:
        items = json.loads(out).get("nftables", [])
    except ValueError:
        return []
    due = {r.get("token"): r.get("due") for r in (decisions or [])}
    found = []
    for item in items:
        rule = item.get("rule")
        if not rule or not str(rule.get("comment", "")).startswith("azazel-edge:"):
            continue
        src = port = decoy = None
        for ex in rule.get("expr", []):
            m = ex.get("match")
            if m:
                field = (m.get("left") or {}).get("payload", {}).get("field")
                if field == "saddr":
                    src = m.get("right")
                elif field == "dport":
                    port = m.get("right")
            if "redirect" in ex:
                decoy = (ex.get("redirect") or {}).get("port")
        until = due.get(rule.get("comment"))
        found.append({"src": src, "port": port, "decoy_port": decoy,
                      "seconds_left": int(until - now) if isinstance(until, (int, float)) else None})
    return found


def decoy_slowing(run=_run) -> dict:
    """How the decoy's replies are slowed now, read from tc (class 1:20 and
    its netem on the upstream egress). A standing setting of the prototype,
    not an Edge decision. Empty when it is not in place."""
    rc, out = run(["ip", "-j", "route", "show", "default"], 5.0)
    try:
        dev = json.loads(out)[0]["dev"] if rc == 0 else None
    except (ValueError, IndexError, KeyError, TypeError):
        dev = None
    if not dev:
        return {}
    found: dict = {}
    rc, out = run(["tc", "-s", "-j", "class", "show", "dev", dev], 5.0)
    try:
        for c in json.loads(out) if rc == 0 else []:
            if c.get("handle") == "1:20":
                found["rate_kbit"] = int(c.get("rate", 0)) * 8 // 1000
                found["bytes"] = int((c.get("stats") or {}).get("bytes", 0))
    except (ValueError, TypeError):
        pass
    rc, out = run(["tc", "-j", "qdisc", "show", "dev", dev], 5.0)
    try:
        for q in json.loads(out) if rc == 0 else []:
            if q.get("kind") == "netem" and q.get("parent") == "1:20":
                delay = (q.get("options") or {}).get("delay") or {}
                found["delay_ms"] = round(float(delay.get("delay", 0)) * 1000)
                found["jitter_ms"] = round(float(delay.get("jitter", 0)) * 1000)
    except (ValueError, TypeError):
        pass
    return found


def deception_light(run=_run, unit_state=None, now: Optional[float] = None) -> dict:
    now = time.time() if now is None else now
    unit_state = unit_state if unit_state is not None else units(run)
    try:
        ev = json.loads(Path(DECOY_EVIDENCE).read_text(encoding="utf-8"))
        evidence_age = int(now - float(ev.get("observed_epoch")))
    except (OSError, ValueError, TypeError):
        evidence_age = None
    decisions = edge_decisions(now=now)
    return {
        "slowing": decoy_slowing(run),
        "units": {u: unit_state.get(u) for u in DECEPTION_UNITS},
        "evidence_age_s": evidence_age,
        "edge": decisions,
        "redirects": active_redirects(run, decisions["recent"], now),
        "lure": lure_light(),
    }


def lure_light(module_path: str = LURE_MODULE, events=None) -> dict:
    """The lure's contacts as its own `summary()` counts them, or why not."""
    import importlib.util
    if not os.path.isfile(module_path):
        return {"state": "not_installed"}
    try:
        spec = importlib.util.spec_from_file_location("azazel_lure", module_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return {"state": "read", "summary": mod.summary(events) if events else mod.summary()}
    except Exception as exc:  # noqa: BLE001 - shown as unreadable, the type only
        return {"state": "unreadable", "reason": type(exc).__name__}


def collect(run=_run, opener=None, *, advice_dir: str = ADVICE_DIR,
            incident_dir: str = INCIDENT_DIR, clock: Callable[[], float] = time.time) -> dict:
    unit_state = units(run)
    status = summarize_status(nexus_status(run))
    route = _default_route()
    nodes = []
    for spec in NODES:
        node = {"key": spec["key"], "name": spec["name"], "kicker": spec["kicker"],
                "units": {u: unit_state[u] for u in (*spec["units"], *spec.get("extra", ()))}}
        if spec["key"] == "upstream":
            node["active"] = None if route is None else bool(route)
            node["detail"] = {"default_route_interface": route or None}
        else:
            node["active"] = _all_active(unit_state, spec["units"])
        nodes.append(node)
    links = [{"from": a["key"], "to": b["key"], "active": a["active"] is True and b["active"] is True}
             for a, b in zip(nodes, nodes[1:])]
    return {
        "at": int(clock()),
        "nodes": nodes,
        "links": links,
        "deception": dict(deception_light(run, unit_state), name="Deception（おとり）"),
        "status": status,
        "ollama": ollama(opener),
        "advice": latest_advice(advice_dir),
        "incidents": incidents(incident_dir),
        "authority": "判断と遮断は Edge だけが行います。Nexus は観測・説明・助言のみ",
    }
