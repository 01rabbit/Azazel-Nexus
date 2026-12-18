"""Offline R3 layout gate. No filesystem or system-manager collection."""
import json
import sys
from collections import Counter
from pathlib import PurePosixPath

LIMIT = 2 * 1024 * 1024


def _unique(items):
    data = dict(items)
    if len(data) != len(items):
        raise ValueError("duplicate field")
    return data


def decode(raw):
    if not isinstance(raw, bytes) or len(raw) > LIMIT:
        raise ValueError("size")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)


def _need(condition):
    if not condition:
        raise ValueError("invalid reference")


def _words(s):
    _need(isinstance(s, str))
    names = s.split()
    _need(len(set(names)) == len(names))
    for name in names:
        _need(name not in (".", "..") and "/" not in name and "\x00" not in name)
    return names


def contract(ref):
    """Expand a separately approved reference. Never dereference any of its paths."""
    _need(isinstance(ref, dict) and set(ref) == set(
        "prefix vendor local dropins wants masks runtime disabled triggers venv aliases "
        "lure ipc listeners required".split()))
    prefix = ref["prefix"]
    _need(_words(prefix) == [prefix])
    local, vendor = "/etc/systemd/system/", "/usr/lib/systemd/system/"
    files, links, units, sockets = [], {}, {}, {}

    def unit(name):
        _need(_words(name) == [name])
        return prefix + name + ("" if name.endswith((".service", ".socket", ".timer")) else ".service")

    def link(path, target, kind, role):
        _need(path not in links and isinstance(target, str) and target)
        links[path] = dict(target=target, kind=kind, role=role)

    names = {}
    for key, base in (("vendor", vendor), ("local", local)):
        for name in _words(ref[key]):
            full = unit(name)
            _need(full not in names)
            names[full] = base + full
            files.append(base + full)
    _need(names)
    for name, entries in ref["dropins"].items():
        for file in _words(entries):
            _need(file.endswith(".conf"))
            files.append(local + unit(name) + ".d/" + file)
    enabled = set()
    for target, entries in ref["wants"].items():
        _need(_words(target) == [target] and target.endswith(".target"))
        for name in _words(entries):
            full = unit(name)
            link(local + target + ".wants/" + full, names[full], "enable", "R")
            enabled.add(full)
    disabled = {unit(x) for x in _words(ref["disabled"])}
    _need(disabled <= names.keys() and not disabled & enabled)
    for full, path in names.items():
        if not full.endswith("@.service"):
            state = "enabled" if full in enabled else "disabled" if full in disabled else "static"
            units[full] = dict(fragment=path, enablement=state, triggers=[])
    for field, base, kind, role, state in (
            ("masks", local, "mask", "R", "masked"),
            ("runtime", "/run/systemd/system/", "runtime-mask", "observe", "masked-runtime")):
        for name in _words(ref[field]):
            full = unit(name)
            _need(not units[full]["enablement"].startswith("masked"))
            link(base + full, "/dev/null", kind, role)
            units[full].update(fragment=base + full, enablement=state)
    for name, targets in ref["triggers"].items():
        values = [unit(x) for x in _words(targets)]
        _need(values and set(values) <= units.keys())
        units[unit(name)]["triggers"] = values
    for name, target in ref["aliases"].items():
        _need(not name.startswith("/") and ".." not in name.split("/"))
        link(ref["venv"] + "/" + name, target, "venv", "R")
    path, target, directory = ref["lure"]
    link(path, target, "alias", "S")
    for name, detail in ref["listeners"].items():
        _need(_words(name) == [name])
        owners, namespace, activation = detail
        holders = [unit(x) if x != "systemd" else x for x in _words(owners)]
        _need(holders and set(holders) <= (set(units) | {"systemd"}))
        _need(namespace in ("host", "separate"))
        activation = unit(activation) if activation is not None else None
        _need(activation is None or (activation.endswith(".socket") and activation in units))
        sockets[ref["ipc"] + "/" + name + "/" + name + ".sock"] = dict(
            holders=holders, namespace=namespace, activation=activation)
    required = [unit(x) for x in _words(ref["required"])]
    _need(required and set(required) <= units.keys())
    paths = files + list(links) + list(sockets) + [directory]
    _need(len(set(paths)) == len(paths) and sockets)
    _need(all(isinstance(x, str) and x.startswith("/") and not x.startswith("//")
              and ".." not in x.split("/") and str(PurePosixPath(x)) == x for x in paths))
    return dict(schema="r3-layout-v1", files=files, links=links, units=units,
                sockets=sockets, lure_directory=directory, required_active=required)


def _index(rows, field):
    if not isinstance(rows, list):
        raise ValueError("rows")
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("row")
        key = row.get(field)
        if not isinstance(key, str) or not key or key in result:
            raise ValueError("identity")
        result[key] = row
    return result


def _same_names(value, expected):
    return (isinstance(value, list) and all(isinstance(v, str) for v in value)
            and sorted(value) == sorted(expected))


def _inventory(profile):
    nodes = {p: {"type": "file"} for p in profile["files"]}
    for p, spec in profile["links"].items():
        if p in nodes:
            raise ValueError("overlap")
        nodes[p] = {"type": "link", "target": spec["target"]}
    for p in profile["sockets"]:
        if p in nodes:
            raise ValueError("overlap")
        nodes[p] = {"type": "socket"}
    nodes[profile["lure_directory"]] = {"type": "directory"}
    return nodes


def _report(layout, health):
    return {"layout": "BLOCK" if layout else "MATCH",
            "health": "BLOCK" if health else "CHECKED",
            "decision": "BLOCK" if layout or health else "LAYOUT_CHECKS_ONLY",
            "layout_findings": dict(layout), "health_findings": dict(health)}


def review(snapshot, *, reference):
    """Accumulate discrepancies, exposing only fixed codes and counts."""
    try:
        profile = contract(reference)
    except (TypeError, KeyError, ValueError, AttributeError):
        return _report({'invalid_reference': 1}, {'incomplete_evidence': 1})
    try:
        if (not isinstance(snapshot, dict) or snapshot.get("schema") != profile["schema"]
                or snapshot.get("complete") is not True):
            raise ValueError("snapshot")
        paths = _index(snapshot.get("nodes"), "path")
        units = _index(snapshot.get("units"), "name")
        listeners = _index(snapshot.get("listeners"), "path")
    except ValueError:
        return _report({"invalid_snapshot": 1}, {"incomplete_evidence": 1})
    layout, health = Counter(), Counter()
    expected = _inventory(profile)
    for actual, wanted, code in ((paths, expected, "node"), (units, profile["units"], "unit"),
                                 (listeners, profile["sockets"], "listener")):
        findings = health if code == "listener" else layout
        for group, diff in (("missing", wanted.keys() - actual.keys()),
                            ("unexpected", actual.keys() - wanted.keys())):
            if diff:
                findings[group + "_" + code] = len(diff)
    for key, spec in expected.items():
        actual = paths.get(key)
        if actual is None:
            continue
        if actual.get("type") != spec["type"]:
            layout["node_type"] += 1
        elif spec["type"] == "link":
            if actual.get("target") != spec["target"]:
                layout[profile["links"][key]["kind"] + "_target"] += 1
        elif "target" in actual:
            layout["unexpected_link_data"] += 1
        if spec["type"] == "file" and (type(actual.get("nlink")) is not int
                                      or actual["nlink"] != 1):
            layout["file_links"] += 1
    for name, spec in profile["units"].items():
        unit = units.get(name)
        if unit is None:
            health["unit_unknown"] += 1
            continue
        for key in ("fragment", "enablement"):
            if unit.get(key) != spec[key]:
                layout["unit_" + key] += 1
        if not _same_names(unit.get("triggers"), spec["triggers"]):
            layout["unit_triggers"] += 1
        masked = spec["enablement"] in ("masked", "masked-runtime")
        if unit.get("loaded") != ("masked" if masked else "loaded"):
            health["load_state"] += 1
        state = unit.get("active")
        if state == "failed":
            health["failed_unit"] += 1
        elif state not in ("active", "inactive", "activating", "reloading", "deactivating"):
            health["unknown_state"] += 1
        if masked and state != "inactive":
            health["masked_unit_active"] += 1
        if name in profile["required_active"] and state != "active":
            health["gateway_not_active"] += 1
    for key, spec in profile["sockets"].items():
        row = listeners.get(key)
        if row is None:
            continue
        if row.get("kind") != "unix-stream" or row.get("listening") is not True:
            health["not_listening"] += 1
        if not _same_names(row.get("holders"), spec["holders"]):
            health["holder"] += 1
        if row.get("namespace") != spec["namespace"]:
            health["namespace"] += 1
        for name in spec["holders"] + ([spec["activation"]] if spec["activation"] else []):
            if name != "systemd" and units.get(name, {}).get("active") != "active":
                health["socket_unit_not_active"] += 1
    return _report(layout, health)


def checked_plan(pair, snapshot, *, reference, budget):
    """Guard a separate synthetic capacity check. Does not start capture."""
    result = review(snapshot, reference=reference)
    if result["decision"] == "BLOCK":
        return result
    capacity = pair.preflight(budget=budget)
    result["capacity"] = {k: capacity[k] for k in ("minimum", "manifest_minimum", "problems")}
    if capacity["problems"]:
        result["decision"] = "BLOCK"
    return result


def main():
    try:
        envelope = decode(sys.stdin.buffer.read(LIMIT + 1))
        _need(isinstance(envelope, dict) and set(envelope) == {"reference", "snapshot"})
        result = review(envelope["snapshot"], reference=envelope["reference"])
    except (ValueError, OSError, RecursionError):
        result = _report({"input_error": 1}, {"incomplete_evidence": 1})
    print(json.dumps(result, sort_keys=True))
    return 2 if result["decision"] == "BLOCK" else 0


if __name__ == "__main__":
    raise SystemExit(main())
