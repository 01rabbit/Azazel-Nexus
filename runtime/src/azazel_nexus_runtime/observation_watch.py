"""Withdrawal-only watchdog for this boot's signed observation interfaces."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import re
import select
import socket
import sys
from dataclasses import dataclass

from azazel_nexus.bootstrap_deadline import read_boottime_ns
from azazel_nexus.fabric_boundary import project_inventory
from azazel_nexus.hil_preflight import read_boot_id
from azazel_nexus.inventory import read_interfaces
from azazel_nexus.observation_status import process_start_ticks

from .activation_markers import MarkerIdentity, inspect_grant_marker
from .netlink import PermanentAddresses as _PermanentAddresses
from .netlink import _IFINFO, _KERNEL_ADDRESS, _messages
from .observation_ticket import CREDENTIAL, EDGE_UNIT, TICKET_SCHEMA, identity_tag
from .status_snapshot import _replace
from .systemd_notify import notify_ready, notify_watchdog

STATUS = Path("/run/azazel-observation/status.json")
SCHEMA = "azazel-nexus/observation-status/1"
INTERVAL = 0.5
_RTMGRP_LINK = 1
_RTM_DELLINK = 17
_HEX = re.compile(r"[0-9a-f]{64}")


class WatchRefused(Exception):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class Ticket:
    key: bytes
    tags: tuple[str, ...]
    marker: MarkerIdentity


def read_ticket(boot_id: str) -> Ticket:
    fd = os.open(CREDENTIAL, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        body = file.read(16385)
    if len(body) > 16384:
        raise ValueError("observation ticket size refused")
    document = json.loads(body)
    if (type(document) is not dict or set(document) != {"schema", "boot_id", "key", "tags", "grant_marker"}
            or document["schema"] != TICKET_SCHEMA or document["boot_id"] != boot_id):
        raise ValueError("observation ticket shape refused")
    key = document["key"]
    tags = document["tags"]
    marker = document["grant_marker"]
    if (type(key) is not str or _HEX.fullmatch(key) is None
            or type(tags) is not list or len(tags) > 64
            or any(type(tag) is not str or _HEX.fullmatch(tag) is None for tag in tags)
            or len(set(tags)) != len(tags)
            or type(marker) is not list or len(marker) != 3
            or any(type(value) is not int or value < 0 for value in marker)):
        raise ValueError("observation ticket data refused")
    return Ticket(bytes.fromhex(key), tuple(tags), MarkerIdentity(*marker))


def resolve_indexes(ticket: Ticket) -> frozenset[int]:
    if not ticket.tags:
        raise WatchRefused("observation_not_commissioned")
    addresses = _PermanentAddresses()
    readouts = read_interfaces(permanent_mac_reader=addresses, strict_enumeration=True)
    projection = project_inventory(readouts)
    if not projection.available or not addresses.unchanged():
        raise WatchRefused("observation_watch_unavailable")
    matches = {tag: [] for tag in ticket.tags}
    for identity in projection.identities:
        tag = identity_tag(ticket.key, identity)
        if tag in matches:
            index, _ = addresses.snapshot.get(identity.kernel_name_observed, (None, None))
            if index is None:
                raise WatchRefused("observation_watch_unavailable")
            matches[tag].append(index)
    if any(len(indexes) != 1 for indexes in matches.values()):
        raise WatchRefused("observation_identity_changed")
    return frozenset(indexes[0] for indexes in matches.values())


def check_events(connection: socket.socket, selected: frozenset[int], timeout: float) -> None:
    """Read the queued kernel events before renewing permission, including rapid detach."""
    for _ in range(64):
        readable, _, _ = select.select([connection], [], [], timeout)
        if not readable:
            return
        timeout = 0
        body, _, flags, sender = connection.recvmsg(65536)
        if not body or flags & socket.MSG_TRUNC or not sender or sender[0] != _KERNEL_ADDRESS[0]:
            raise WatchRefused("observation_watch_unavailable")
        for kind, _, _, _, payload in _messages(body):
            if kind in (2, 3, 4):  # error, unexpected multipart end, overrun
                raise WatchRefused("observation_watch_unavailable")
            if kind == _RTM_DELLINK and _IFINFO.unpack_from(payload)[3] in selected:
                raise WatchRefused("observation_identity_changed")
    raise WatchRefused("observation_watch_unavailable")


def _publish(path: Path, boot_id: str, state: str, reason: str,
             ticket: Ticket | None = None, process_ticks: int | None = None) -> None:
    document = dict(schema=SCHEMA, state=state, reason=reason, boot_id=boot_id,
                    observed_boottime_ns=read_boottime_ns(),
                    grant_marker=None if ticket is None else list(ticket.marker),
                    watch_pid=None if ticket is None else os.getpid(),
                    watch_started_ticks=process_ticks)
    _replace(path, json.dumps(document, separators=(",", ":")).encode() + b"\n", 0o644)


def _watch(boot_id: str, *, path: Path) -> None:
    # A restart cannot restore observation after a crash, missing notifications,
    # or loss followed by reappearance. The kernel boot clears this lock.
    fd = os.open(path.with_name("started"), os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as witness:
        # A POSIX write lock needs a writable fd. Snapshot readers have only
        # read permission, so they cannot impersonate the live watcher.
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        process_ticks = process_start_ticks(os.getpid())
        if process_ticks is None:
            raise WatchRefused("observation_watch_unavailable")
        witness.write(f"{os.getpid()} {process_ticks}\n")
        witness.flush()
        os.fchmod(fd, 0o644)
        _observe(read_ticket(boot_id), boot_id, process_ticks, path)


def _observe(ticket: Ticket, boot_id: str, process_ticks: int, path: Path) -> None:
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as links:
        links.bind((0, _RTMGRP_LINK))
        selected = resolve_indexes(ticket)
        admitted = False
        last_positive = None
        while True:
            if inspect_grant_marker(EDGE_UNIT) != ticket.marker:
                raise WatchRefused("observation_watch_unavailable")
            if resolve_indexes(ticket) != selected:
                raise WatchRefused("observation_identity_changed")
            check_events(links, selected, 0)
            sampled = read_boottime_ns()
            if last_positive is not None and sampled - last_positive >= 2_000_000_000:
                raise WatchRefused("observation_watch_unavailable")
            _publish(path, boot_id, "ready", "unique_signed_observation_match",
                     ticket, process_ticks)
            last_positive = sampled
            if not admitted:
                notify_ready()
                admitted = True
            notify_watchdog()
            check_events(links, selected, INTERVAL)


def main(argv=None) -> int:
    if (sys.argv[1:] if argv is None else argv):
        return 2
    try:
        boot_id = read_boot_id()
    except Exception:  # no positive projection without the kernel boot
        return 1
    try:
        _watch(boot_id, path=STATUS)
    except FileExistsError:
        # Leave any recorded commissioning-required reason visible.
        print("Observation watch refused a same-boot restart.", file=sys.stderr)
        return 1
    except Exception as exc:  # only fixed reasons leave this process
        reason = exc.reason if isinstance(exc, WatchRefused) else "observation_watch_unavailable"
        state = ("unavailable" if reason == "observation_watch_unavailable"
                 else "commissioning_required")
        try:
            _publish(STATUS, boot_id, state, reason)
        except Exception:  # the old READY expires and also requires a live process
            pass
        print(f"Observation withdrawn: {reason}", file=sys.stderr, flush=True)
        return 1
