#!/usr/bin/env python3
"""Upstream attacks as incidents for M.I.O. advice (prototype).

The enforcing Edge on the upstream side writes its own record
(events.jsonl) but does not reach the Nexus intake, so the product's
incident path never sees these attacks. This reads Edge's record and the
decoy's, groups one source's alerts of one kind into an incident, and writes
a snapshot the advice watcher reads (mio_advise.py --edge-incidents).

Each row has the recent-incidents/v1 shape, so the strict reader accepts it,
and a closed-vocabulary `edge` part: what Edge carried out (its own record),
the ports, the lease, and the decoy contact counts. No address, no username
and no free text from the attacker leave this script; the incident id is a
hash.

Runs as root from a timer (the two records are root's and the decoy's);
writes one 0644 file. Decides and changes nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path

EDGE_EVENTS = Path("/var/lib/azazel-edge-enforce/events.jsonl")
DECOY_EVENTS = Path("/var/lib/azazel/lure/events.jsonl")
OUT = Path("/run/azazel-edge-incidents/incidents.json")
SCHEMA = "azazel-field-console/edge-incidents/v1"
RECENT_SCHEMA = "azazel-nexus/recent-incidents/v1"
#: The prototype's upstream rules (wan.rules) and the technique each names.
SID_TECHNIQUE = {9100001: "T1110", 9100002: "T1046", 9100003: "T1046", 9100004: "T1046"}
SID_KIND = {9100001: "ssh_brute_force", 9100002: "scan_then_ssh", 9100003: "scan_then_web",
            9100004: "port_scan"}
ACTIONS = {"observe", "notify", "throttle", "redirect", "isolate"}
POLICY_REASONS = {"severity_critical_contains_immediately", "severity_high_redirect_to_decoy",
                  "severity_elevated_throttle_reversible", "severity_moderate_operator_notification",
                  "baseline_observe_only"}
GAP_S = 600           # a source quiet this long starts a new incident
WINDOW_S = 6 * 3600   # incidents older than this are dropped
OPEN_S = 600
TAIL_BYTES = 2 * 1024 * 1024


def _tail(path: Path) -> list:
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - TAIL_BYTES))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    rows = []
    for line in lines[1:] if size > TAIL_BYTES else lines:
        try:
            rows.append(json.loads(line[line.index("{"):]))
        except ValueError:
            continue
    return rows


def _epoch(iso) -> float | None:
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(iso).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def build(edge_rows: list, decoy_rows: list, now: float) -> dict:
    events = []
    for d in edge_rows:
        n, e = d.get("normalized") or {}, d.get("enforcement") or {}
        sid, at, src = n.get("sid"), n.get("ingest_epoch"), n.get("src_ip")
        if sid not in SID_TECHNIQUE or not isinstance(at, (int, float)) or not src or now - at > WINDOW_S:
            continue
        events.append((str(src), int(sid), float(at), n, e))
    events.sort(key=lambda x: x[2])
    groups: dict = {}
    order = []
    for src, sid, at, n, e in events:
        key = (src, sid)
        g = groups.get(key)
        if g is None or at - g["last"] > GAP_S:
            g = {"src": src, "sid": sid, "first": at, "last": at, "events": []}
            groups[key] = g
            order.append(g)
        g["last"] = at
        g["events"].append((n, e))
    incidents = []
    for g in order:
        applied = [(n, e) for n, e in g["events"]
                   if e.get("selected_action") == "redirect" and e.get("result") == "applied"]
        last_n, last_e = (applied or g["events"])[-1]
        meta = last_e.get("metadata") or {}
        action = last_e.get("selected_action") if last_e.get("selected_action") in ACTIONS else "observe"
        reason = str(last_e.get("policy_reason") or "")
        protected = "protected_flow" in reason
        cooldown = "cooldown" in reason
        base_reason = reason.split(":", 1)[0]
        service = "http" if g["sid"] == 9100003 else "ssh"
        contacts = [r for r in decoy_rows if r.get("src") == g["src"] and r.get("via") == "edge_redirect"
                    and r.get("service") == service and (_epoch(r.get("at")) or 0) >= g["first"] - 5
                    and (_epoch(r.get("at")) or 0) <= g["last"] + GAP_S]
        logins = sum(int((r.get("ssh") or {}).get("attempts") or 0) for r in contacts)
        web = sum(1 for r in contacts if r.get("service") == "http")
        ident = "inc-" + hashlib.sha256(f"{g['src']}|{g['sid']}|{g['first']}".encode()).hexdigest()[:16]
        incidents.append({
            "row": {
                "incident_id": ident,
                "state": "open" if now - g["last"] < OPEN_S else "closed",
                "first_seen": g["first"], "last_seen": g["last"],
                "count": len(g["events"]),
                "most_severe": min(int(n.get("severity") or 3) for n, _ in g["events"]),
                "edge_would": action,
                "policy_reason": base_reason if base_reason in POLICY_REASONS else "other",
                "technique_ids": [SID_TECHNIQUE[g["sid"]]],
                "explanation": {"state": "pending", "route": "unavailable", "outcome": "unavailable",
                                "summary": "", "knowledge_refs": [], "failure_codes": []},
            },
            "edge": {
                "kind": SID_KIND[g["sid"]],
                "side": "upstream",
                "result": "applied" if applied else ("refused_protected" if protected else
                                                     "cooldown" if cooldown else
                                                     str(last_e.get("result") or "unknown")[:32]),
                "redirects_applied": len(applied),
                "original_port": meta.get("original_dst_port") if isinstance(meta.get("original_dst_port"), int) else None,
                "decoy_port": meta.get("selected_decoy_port") if isinstance(meta.get("selected_decoy_port"), int) else None,
                "lease_s": int(meta["release_due_epoch"] - last_n.get("ingest_epoch", 0))
                if isinstance(meta.get("release_due_epoch"), (int, float)) else None,
                "decoy_contacts": len(contacts),
                "decoy_login_attempts": logins,
                "decoy_web_requests": web,
            },
        })
    incidents = incidents[-20:]
    return {"schema": SCHEMA, "written_at": now, "incidents": incidents[::-1]}


def write(snapshot: dict, path: Path = OUT) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o755)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".incidents-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, ensure_ascii=False, indent=1)
        os.chmod(temp, 0o644)
        os.replace(temp, path)
    except BaseException:
        os.unlink(temp)
        raise


def main(argv=None) -> int:
    snapshot = build(_tail(EDGE_EVENTS), _tail(DECOY_EVENTS), time.time())
    write(snapshot)
    if "--print" in (argv or sys.argv[1:]):
        print(json.dumps(snapshot, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
