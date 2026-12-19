"""Read Edge v2 ownership plus live nft state. No Edge-supplied approval."""

from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import stat
import time
import uuid

from tools.os_guard_controller import Flow, Nft, Snapshot, Unsafe, boottime


@dataclass(frozen=True)
class Approval:
    # Independent OS policy binds a specific task and full translated scope.
    task_id: str
    flow: Flow


@dataclass(frozen=True)
class Evidence:
    epoch: str
    serial: int
    observed_ns: int
    valid_until_ns: int
    topology_ok: bool
    listener_ok: bool
    observation_ok: bool
    approvals: tuple[Approval, ...]


def _unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise Unsafe("duplicate JSON property")
        result[name] = value
    return result


def _read_ledger(path, uid):
    # Trusted OS configuration fixes the parent directory, filename and UID.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise Unsafe("untrusted ledger")
        data = stream.read(8 * 1024 * 1024 + 1)
        after = os.fstat(fd)
        if (len(data) > 8 * 1024 * 1024 or info.st_mtime_ns != after.st_mtime_ns
                or info.st_ctime_ns != after.st_ctime_ns or len(data) != info.st_size):
            raise Unsafe("unstable or oversized ledger")
        return data


def _hash(text):
    value = 0xcbf29ce484222325
    for byte in text.encode("utf-8"):
        value = ((value ^ byte) * 0x100000001b3) & ((1 << 64) - 1)
    return value


def _identity(trace, flow):
    key = f"{flow.source}>{flow.original}:tcp:{flow.port}"
    resource = f"nft:inet:azazel_edge:prerouting:{flow.ingress}:{key}"
    task = "release-%016x" % _hash(f"{trace}|redirect|{resource}")
    return task, key, resource, 0xA2E00000 | max(1, _hash(task) & 0xfffff)


def _expressions(flow, mark):
    def match(left, right):
        return {"match": {"op": "==", "left": left, "right": right}}

    def payload(proto, field):
        return {"payload": {"protocol": proto, "field": field}}

    addr = "ip6" if ":" in flow.source else "ip"
    return [
        match({"meta": {"key": "iifname"}}, flow.ingress),
        match(payload(addr, "saddr"), flow.source),
        match(payload(addr, "daddr"), flow.original),
        match(payload("tcp", "dport"), flow.port),
        {"mangle": {"key": {"ct": {"key": "mark"}}, "value": mark}},
        {"redirect": {"port": 18080}},
    ]


def _same(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(
        right, sort_keys=True, allow_nan=False)


def verify(evidence, ledger, live, boot, now, wall):
    if (type(evidence) is not Evidence or type(evidence.approvals) is not tuple
            or len(evidence.approvals) > 64 or type(evidence.valid_until_ns) is not int
            or str(uuid.UUID(boot)) != boot or not math.isfinite(wall)
            or wall <= 0 or ledger["schema_version"] != "azazel-release-ledger/v2"
            or type(ledger["tasks"]) is not list or type(live["nftables"]) is not list):
        raise Unsafe("invalid evidence")
    rows = live["nftables"]
    chains = [item["chain"] for item in rows if "chain" in item]
    identity = {"family": "inet", "table": "azazel_edge"}
    if len(chains) != 1 or any(chains[0].get(k) != v for k, v in
                               dict(identity, name="prerouting", type="nat", hook="prerouting").items()):
        raise Unsafe("wrong Edge chain")
    deadline = evidence.valid_until_ns
    flows = []
    for approval in evidence.approvals:
        if type(approval) is not Approval or type(approval.flow) is not Flow:
            raise Unsafe("bad scope")
        flow = approval.flow
        if any(":" in value for value in (flow.source, flow.original, flow.local)):
            raise Unsafe("pinned Edge does not admit IPv6 redirects")
        tasks = [t for t in ledger["tasks"] if t["task_id"] == approval.task_id]
        if len(tasks) != 1:
            raise Unsafe("missing or duplicate ownership")
        task = tasks[0]
        trace = task["trace_id"]
        if type(trace) is not str or not trace:
            raise Unsafe("invalid trace")
        name, key, resource, mark = _identity(trace, flow)
        token = "azazel-edge:" + name
        required = dict(task_id=name, owner_token=token, status="active", action="redirect",
                        mechanism="nft_flow_redirect", protocol="tcp", iface=flow.ingress,
                        source_ip=flow.source, destination_ip=flow.original,
                        destination_port=flow.port, redirect_port=18080, ct_mark=mark,
                        resource_key=resource, flow_key=key, due_boot_id=boot)
        if not _same({k: task.get(k) for k in required}, required):
            raise Unsafe("wrong Edge task")
        rules = [r["rule"] for r in rows if r.get("rule", {}).get("comment") == token]
        if (len(rules) != 1 or any(rules[0].get(k) != v for k, v in
                                  dict(identity, chain="prerouting").items())
                or not _same(rules[0]["expr"], _expressions(flow, mark))):
            raise Unsafe("live rule mismatch")
        due, ticks = task["due_epoch"], task["due_boottime_ns"]
        if (type(due) not in (int, float) or not math.isfinite(due)
                or type(ticks) is not int or ticks <= now or due <= wall):
            raise Unsafe("expired Edge task")
        deadline = min(deadline, ticks, now + int((due - wall) * 1_000_000_000))
        flows.append(flow)
    return Snapshot(evidence.epoch, evidence.serial, evidence.observed_ns, deadline,
                    evidence.topology_ok, evidence.listener_ok, evidence.observation_ok,
                    tuple(flows), tuple(flows))


class EdgeReader:
    def __init__(self, path, uid, authority):
        if not Path(path).is_absolute() or type(uid) is not int or uid < 0:
            raise Unsafe("invalid ledger configuration")
        self.path, self.uid, self.authority = path, uid, authority

    def __call__(self):
        evidence = self.authority()
        boot = Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip()
        data = _read_ledger(self.path, self.uid)
        rules = Nft._run(["-j", "-n", "list", "chain", "inet", "azazel_edge", "prerouting"])
        if data != _read_ledger(self.path, self.uid):
            raise Unsafe("ledger changed during readback")
        return verify(evidence, json.loads(data, object_pairs_hook=_unique),
                      json.loads(rules, object_pairs_hook=_unique), boot, boottime(), time.time())
