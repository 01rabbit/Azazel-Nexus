"""Live state for the field console's linked-loop view.

Every value comes from a source on the host: systemd, `azazel-nexus status
--json`, Ollama on loopback, the explainer's snapshots and the M.I.O.
prototype's advice files. A missing or unreadable source becomes 「不明」
(None in JSON); nothing is inferred beyond what the source says.
"""

from __future__ import annotations

import json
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
)
NEXUS_CLI = "/opt/azazel-nexus/venv/bin/azazel-nexus"
OLLAMA = "http://127.0.0.1:11434"
ADVICE_DIR = "/var/lib/azazel/field-console/advice"
INCIDENT_DIR = "/var/lib/azazel/run/incident-explain-status"
MAX_JSON_BYTES = 512 * 1024
UNKNOWN = None

#: The loop as the console draws it, in order, then Deception beside it.
#: `units` decide whether a node counts as active; `extra` are shown only.
NODES = (
    {"key": "upstream", "name": "上流", "kicker": "UPSTREAM", "units": ()},
    {"key": "edge", "name": "Edge ゲートウェイ（観測）", "kicker": "EDGE",
     "units": ("azazel-debian-gateway", "azazel-edge-gateway"),
     "extra": ("azazel-debian-gateway-ap", "azazel-debian-gateway-dns",
               "azazel-gateway-observation-watch")},
    {"key": "intake", "name": "取り込み", "kicker": "INTAKE", "units": ("azazel-edge-intaked",)},
    {"key": "explain", "name": "説明", "kicker": "EXPLAIN", "units": ("azazel-incident-explaind",)},
    {"key": "knowledge", "name": "Knowledge Lite", "kicker": "KNOWLEDGE",
     "units": ("azazel-knowledge-lited",)},
    {"key": "mio", "name": "M.I.O. 助言", "kicker": "M.I.O.", "units": ("azazel-mio-entryd",),
     "extra": ("ollama",)},
    {"key": "audit", "name": "監査", "kicker": "AUDIT", "units": ("azazel-auditd-loop",)},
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


def units(run=_run) -> dict[str, dict]:
    """ActiveState/SubState for each unit, from one `systemctl show`."""
    names = [u if "." in u else u + ".service" for u in UNITS]
    rc, out = run(["systemctl", "show", "-p", "Id,ActiveState,SubState,LoadState", *names], 10.0)
    found: dict[str, dict] = {u: {"active": UNKNOWN, "sub": UNKNOWN, "load": UNKNOWN} for u in UNITS}
    if rc != 0:
        return found
    for block, unit in zip(out.split("\n\n"), UNITS):
        fields = dict(line.split("=", 1) for line in block.strip().splitlines() if "=" in line)
        found[unit] = {"active": fields.get("ActiveState") or UNKNOWN,
                       "sub": fields.get("SubState") or UNKNOWN,
                       "load": fields.get("LoadState") or UNKNOWN}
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
    return record


def _str(record: dict, *keys: str) -> str:
    for key in keys:
        value = record.get(key)
        if isinstance(value, str):
            return value
    return UNKNOWN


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
        return {
            "file": path.name,
            "state": _str(record, "state"),
            "model": _str(record, "model"),
            "generated_at": _str(record, "created_at", "generated_at"),
            "incident_id": incident if isinstance(incident, str) else dig(record, "incident_ref", "incident_id"),
            "label": _str(record, "label"),
            "demo": record.get("input") == "demo",
            "grounded_techniques": [t for t in record.get("grounded_techniques") or [] if isinstance(t, str)][:8],
            "unverified_values": len(record.get("unverified_values") or []),
            "text": text[:2000] if isinstance(text, str) else "",
            "truncated": bool(record.get("truncated")),
            "reason": _str(record, "reason"),
        }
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
        "deception": {"name": "Deception", "state": "設計段階（ADR-0023 提案）・未実装", "active": False},
        "status": status,
        "ollama": ollama(opener),
        "advice": latest_advice(advice_dir),
        "incidents": incidents(incident_dir),
        "authority": "判断と遮断は Edge だけが行います。Nexus は観測・説明・助言のみ",
    }
