"""Offline comparison of synthetic normalized readback. No grants or OS I/O.
Caller supplies one coherent observation and independently reviewed table shapes.
A match is not proof of acquisition, provenance, or continuous enforcement.
"""
from dataclasses import dataclass
from ipaddress import IPv4Address
import re
from tools.os_edge_verifier import verify
from tools.os_guard_controller import Flow, Unsafe
from tools.os_guard_mirror import PRIMARY, SECONDARY


@dataclass(frozen=True)
class Table:
    name: str
    shape: bytes  # normalized non-member content, including epoch and chains
    members: tuple  # (Flow, absolute lease expiry in boot ns)


def compare(evidence, ledger, live, boot, now, wall, *, epoch, last_serial,
            wan, shapes, tables):
    if (type(epoch) is not str or not re.fullmatch('[0-9a-f]{32}', epoch)
            or type(wall) not in (int, float) or type(now) is not int or now < 0 or type(last_serial) is not int
            or last_serial < -1 or type(wan) is not tuple or not wan
            or any(type(i) is not str or i in ('br0', 'lo') or not re.fullmatch(
                r'[A-Za-z][A-Za-z0-9_.-]{0,14}', i) for i in wan)
            or len(set(wan)) != len(wan)):
        raise Unsafe('invalid context')
    snap = verify(evidence, ledger, live, boot, now, wall)
    if (snap.epoch != epoch or type(snap.serial) is not int or snap.serial <= last_serial
            or type(snap.observed_ns) is not int or not 0 <= snap.observed_ns <= now
            or now - snap.observed_ns > 250_000_000 or snap.valid_until_ns <= now
            or snap.topology_ok is not True or snap.listener_ok is not True
            or snap.observation_ok is not True):
        raise Unsafe('stale or incomplete')
    def scope(f):
        if (type(f) is not Flow or type(f.ingress) is not str or f.ingress not in wan
                or type(f.port) is not int or f.port not in (80, 8080)):
            raise Unsafe('scope')
        for value in (f.source, f.original, f.local):
            try:
                ip = IPv4Address(value)
            except ValueError:
                raise Unsafe('address') from None
            if (type(value) is not str or str(ip) != value or ip.is_loopback
                    or ip.is_unspecified or ip.is_multicast or ip.is_reserved):
                raise Unsafe('address')
        return f
    expected = {scope(f) for f in snap.approved_flows}
    if (len(expected) != len(evidence.approvals)
            or len({a.task_id for a in evidence.approvals}) != len(expected)):
        raise Unsafe('duplicate approval')
    if type(tables) is not tuple or type(shapes) is not tuple or len(tables) != 2 or len(shapes) != 2:
        raise Unsafe('missing pair')
    previous = None
    for table, name, shape in zip(tables, (PRIMARY, SECONDARY), shapes):
        if (type(table) is not Table or table.name != name or type(shape) is not bytes
                or not shape or type(table.shape) is not bytes or table.shape != shape
                or type(table.members) is not tuple or len(table.members) != len(expected)):
            raise Unsafe('table mismatch')
        found = {}
        for row in table.members:
            if type(row) is not tuple or len(row) != 2:
                raise Unsafe('bad row')
            f, expiry = row
            if scope(f) not in expected or f in found:
                raise Unsafe('membership')
            if type(expiry) is not int or not now < expiry <= min(now + 500_000_000, snap.valid_until_ns):
                raise Unsafe('lease lifetime')
            found[f] = expiry
        if previous is not None and previous != found:
            raise Unsafe('pair mismatch')
        previous = found
    return 'SYNTHETIC_MATCH_ONLY'
