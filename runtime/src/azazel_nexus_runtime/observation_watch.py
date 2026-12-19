"""Withdrawal-only watchdog for this boot's signed observation interfaces."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import sys
import uuid
from dataclasses import dataclass

from azazel_nexus.bootstrap_deadline import read_boottime_ns
from azazel_nexus.fabric_boundary import interface_composite_field_count as _max_identity_fields
from azazel_nexus.fabric_boundary import project_inventory
from azazel_nexus.boot_id import BootIdRefused, read_current_boot_id
from azazel_nexus.inventory import read_interfaces
from azazel_nexus.observation_status import MAX_READY_AGE_NS, process_start_ticks

from .activation_markers import MarkerIdentity, inspect_grant_marker
from .netlink import PermanentAddresses as _PermanentAddresses
from .netlink import _IFINFO, _KERNEL_ADDRESS, _attributes, _messages
from .observation_ticket import (
    Binding, CREDENTIAL, EDGE_UNIT, GATEWAY_CREDENTIAL, GATEWAY_ROLES,
    GATEWAY_TICKET_SCHEMA, GATEWAY_UNIT, TICKET_SCHEMA, composite, identity_tag,
)
from .status_snapshot import _replace
from .systemd_notify import notify_ready, notify_watchdog

STATUS = Path("/run/azazel-observation/status.json")
SCHEMA = "azazel-nexus/observation-status/1"
GATEWAY_STATUS = Path("/run/azazel-gateway-observation/status.json")
GATEWAY_SOURCE = GATEWAY_STATUS.parent / "source/acquisition.json"
GATEWAY_SCHEMA = "azazel-nexus/observation-status/3"
INTERVAL = 0.5
#: Before the first READY the signed paths must hold the gateway topology
#: without a break for SETTLE_NS. A topology that is not there yet (the
#: upstream station still associating, or dropped once by a failed lease)
#: restarts the count until SETTLE_DEADLINE_NS, inside the unit's 30-second
#: startup budget (ADR-0017). An identity mismatch, an ambiguous match, a
#: different link instance or a deleted link still refuses at once.
SETTLE_NS = 5_000_000_000
SETTLE_DEADLINE_NS = 20_000_000_000
_RTMGRP_LINK = 1
_RTM_DELLINK = 17
_RTM_NEWLINK = 16
_IFLA_IFNAME = 3
_IFLA_MASTER = 10
_IFF_UP = 1
_IFF_LOWER_UP = 1 << 16
_HEX = re.compile(r"[0-9a-f]{64}")


class WatchRefused(Exception):
    def __init__(self, reason: str, *, detail: str = "unclassified"):
        self.detail = detail
        self.phase = "unknown"
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class Ticket:
    key: bytes
    bindings: tuple[Binding, ...]
    marker: MarkerIdentity
    #: False only for a gateway ticket whose signed topology has no protected
    #: Ethernet port (ADR-0026); then bindings are the WAN and the AP.
    wired_signed: bool = True


@dataclass(frozen=True)
class GatewayLinks:
    wan: int
    wired: int | None  # None: no protected Ethernet port was signed (ADR-0026)
    ap: int
    bridge: int

    def selected(self) -> frozenset[int]:
        return frozenset(index for index in (self.wan, self.wired, self.ap, self.bridge)
                         if index is not None)


def read_ticket(boot_id: str, *, gateway: bool = False) -> Ticket:
    credential = GATEWAY_CREDENTIAL if gateway else CREDENTIAL
    schema = GATEWAY_TICKET_SCHEMA if gateway else TICKET_SCHEMA
    fd = os.open(credential, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        body = file.read(16385)
    if len(body) > 16384:
        raise ValueError("observation ticket size refused")
    document = json.loads(body)
    if (type(document) is not dict or set(document) != {"schema", "boot_id", "key", "bindings", "grant_marker"}
            or document["schema"] != schema or document["boot_id"] != boot_id):
        raise ValueError("observation ticket shape refused")
    key = document["key"]
    bindings = document["bindings"]
    marker = document["grant_marker"]
    if (type(key) is not str or _HEX.fullmatch(key) is None
            or type(marker) is not list or len(marker) != 3
            or any(type(value) is not int or value < 0 for value in marker)):
        raise ValueError("observation ticket data refused")
    wired_signed = True
    if gateway:
        if type(bindings) is not dict or set(bindings) != set(GATEWAY_ROLES):
            raise ValueError("gateway observation bindings refused")
        # Only the protected Ethernet role may be null, its signed absence.
        if any(bindings[role] is None for role in GATEWAY_ROLES if role != "protected_wired"):
            raise ValueError("gateway observation bindings refused")
        wired_signed = bindings["protected_wired"] is not None
        bindings = [bindings[role] for role in GATEWAY_ROLES if bindings[role] is not None]
    elif type(bindings) is not list or len(bindings) > 64:
        raise ValueError("passive observation bindings refused")
    parsed = tuple(_binding(binding) for binding in bindings)
    if len({binding.selector for binding in parsed}) != len(parsed):
        raise ValueError("duplicate observation binding")
    return Ticket(bytes.fromhex(key), parsed, MarkerIdentity(*marker), wired_signed)


def _binding(raw) -> Binding:
    field_count = _max_identity_fields()
    if type(raw) is not dict or set(raw) != {"fields", "selector", "identity"}:
        raise ValueError("observation binding shape refused")
    fields = raw["fields"]
    if (type(fields) is not list or not fields or len(fields) > field_count
            or any(type(index) is not int or not 0 <= index < field_count
                   for index in fields)
            or fields != sorted(set(fields))
            or any(type(raw[name]) is not str or _HEX.fullmatch(raw[name]) is None
                   for name in ("selector", "identity"))):
        raise ValueError("observation binding data refused")
    return Binding(tuple(fields), raw["selector"], raw["identity"])


def _resolved_links(ticket: Ticket):
    if not ticket.bindings:
        raise WatchRefused("observation_not_commissioned")
    addresses = _PermanentAddresses()
    readouts = read_interfaces(permanent_mac_reader=addresses, strict_enumeration=True)
    projection = project_inventory(readouts)
    if not projection.available or not addresses.unchanged():
        raise WatchRefused("observation_watch_unavailable")
    identities = [(identity.kernel_name_observed, composite(identity))
                  for identity in projection.identities]
    matches_by_role = []
    for binding in ticket.bindings:
        matches = [(name, fields) for name, fields in identities
                   if identity_tag(ticket.key, fields, binding.fields) == binding.selector]
        if len(matches) != 1:
            raise WatchRefused("observation_identity_changed")
        name, fields = matches[0]
        if identity_tag(ticket.key, fields) != binding.identity:
            raise WatchRefused("observation_identity_changed")
        index, _ = addresses.snapshot.get(name, (None, None))
        if index is None:
            raise WatchRefused("observation_watch_unavailable")
        matches_by_role.append((name, index))
    return matches_by_role, addresses.snapshot


def resolve_indexes(ticket: Ticket) -> frozenset[int]:
    links, _ = _resolved_links(ticket)
    return frozenset(index for _, index in links)


def resolve_gateway(ticket: Ticket) -> GatewayLinks:
    links, snapshot = _resolved_links(ticket)
    return _gateway_links(ticket, links, snapshot)


def _gateway_links(ticket: Ticket, links, snapshot) -> GatewayLinks:
    from .gateway_topology import read_gateway_topology

    if ticket.wired_signed:
        ((wan, wan_index), (wired, wired_index), (ap, ap_index)) = links
    else:
        ((wan, wan_index), (ap, ap_index)) = links
        wired, wired_index = None, None
    try:
        bridge = read_gateway_topology(wan, wired, ap, snapshot)
    except (OSError, ValueError):
        raise WatchRefused("observation_identity_changed") from None
    return GatewayLinks(wan_index, wired_index, ap_index, bridge)


def settle_gateway(ticket: Ticket, connection, *, clock=None) -> GatewayLinks:
    """Wait, before any epoch opens, for the commissioned paths to settle.

    Nothing has been admitted yet, so a topology that is still coming up is
    not a loss: it is retried, never latched. The signed identities and their
    link instances are fixed by the first resolution and checked on every
    poll, so the wait cannot bind a different path. After the first READY the
    ordinary rules apply unchanged: any drift withdraws for the whole boot.
    """
    clock = read_boottime_ns if clock is None else clock
    started = clock()
    instances, _ = _resolved_links(ticket)
    selected = frozenset(index for _, index in instances)
    candidate = None
    stable_since = None
    while True:
        links, snapshot = _resolved_links(ticket)
        if links != instances:
            raise WatchRefused("observation_identity_changed")
        try:
            current = _gateway_links(ticket, links, snapshot)
        except WatchRefused:
            current = None
        now = clock()
        if current is None or current != candidate:
            candidate = current
            stable_since = None if current is None else now
        elif now - stable_since >= SETTLE_NS:
            return candidate
        if now - started >= SETTLE_DEADLINE_NS:
            raise WatchRefused("observation_identity_changed")
        # A deleted signed link refuses here as after READY; flag changes are
        # read again from the topology on the next poll.
        check_events(connection, selected, INTERVAL)


def check_events(connection: socket.socket, selected: frozenset[int], timeout: float,
                 *, gateway: GatewayLinks | None = None) -> None:
    """Read the queued kernel events before renewing permission, including rapid detach."""
    for _ in range(64):
        readable, _, _ = select.select([connection], [], [], timeout)
        if not readable:
            return
        timeout = 0
        body, _, flags, sender = connection.recvmsg(65536)
        if not body or flags & socket.MSG_TRUNC or not sender or sender[0] != _KERNEL_ADDRESS[0]:
            raise WatchRefused("observation_watch_unavailable", detail="event_gap")
        for kind, _, _, _, payload in _messages(body):
            if kind in (2, 3, 4):  # error, unexpected multipart end, overrun
                raise WatchRefused("observation_watch_unavailable", detail="event_gap")
            if kind == _RTM_DELLINK and _IFINFO.unpack_from(payload)[3] in selected:
                raise WatchRefused("observation_identity_changed", detail="link_removed")
            if kind == _RTM_NEWLINK and gateway is not None:
                _, _, _, index, flags, _ = _IFINFO.unpack_from(payload)
                attrs = tuple(_attributes(payload))
                masters = [struct.unpack("I", value)[0]
                           for attr, value in attrs if attr == _IFLA_MASTER]
                if index in selected:
                    expected_flags = _IFF_UP
                    if index in (gateway.wan, gateway.wired):
                        expected_flags |= _IFF_LOWER_UP
                    if flags & expected_flags != expected_flags:
                        detail = "link_flags"
                        if index == gateway.wan and flags & _IFF_UP and not masters:
                            detail = "wan_carrier_lost"
                        raise WatchRefused("observation_identity_changed", detail=detail)
                if index == gateway.bridge:
                    names = [value for attr, value in attrs if attr == _IFLA_IFNAME]
                    if names and names != [b"br0\0"]:
                        raise WatchRefused("observation_identity_changed", detail="topology_change")
                if index in (gateway.wired, gateway.ap):
                    if masters != [gateway.bridge]:
                        raise WatchRefused("observation_identity_changed", detail="topology_change")
                elif gateway.bridge in masters or (index == gateway.wan and masters):
                    raise WatchRefused("observation_identity_changed", detail="topology_change")
    raise WatchRefused("observation_watch_unavailable", detail="event_gap")


def _publish(path: Path, boot_id: str, state: str, reason: str,
             *, ticket: Ticket | None = None, process_ticks: int | None = None,
             observed: int | None = None, gateway: bool = False,
             epoch: str | None = None) -> None:
    document = dict(schema=GATEWAY_SCHEMA if gateway else SCHEMA, state=state, reason=reason, boot_id=boot_id,
                    observed_boottime_ns=read_boottime_ns() if observed is None else observed,
                    grant_marker=None if ticket is None else list(ticket.marker),
                    watch_pid=None if ticket is None else os.getpid(),
                    watch_started_ticks=process_ticks)
    if gateway:
        document["acquisition_epoch"] = epoch
        # What the signed topology says about a protected Ethernet port
        # (ADR-0026), known only from the ticket of a ready watcher.
        document["protected_ethernet"] = (
            None if ticket is None or state != "ready"
            else "signed" if ticket.wired_signed else "none_signed")
    _replace(path, json.dumps(document, separators=(",", ":")).encode() + b"\n", 0o644)


def _watch(boot_id: str, *, path: Path, gateway: bool = False) -> None:
    # A restart cannot restore observation after a crash, missing notifications,
    # or loss followed by reappearance. The kernel boot clears this lock.
    fd = os.open(path.with_name("started"), os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as witness:
        # A POSIX write lock needs a writable fd. Snapshot readers have only
        # read permission, so they cannot impersonate the live watcher.
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0)
        process_ticks = process_start_ticks(os.getpid())
        if process_ticks is None:
            raise WatchRefused("observation_watch_unavailable")
        witness.write(f"{os.getpid()} {process_ticks}\n")
        witness.flush()
        os.fchmod(fd, 0o644)
        if gateway:
            try:
                _observe(read_ticket(boot_id, gateway=True), boot_id, process_ticks, path, fd,
                         gateway=True)
            finally:
                # Withdraw the capture handoff before releasing the lifetime lock.
                # The dependent units also stop if the watcher exits abruptly.
                try:
                    GATEWAY_SOURCE.unlink(missing_ok=True)
                except OSError:
                    pass
        else:
            _observe(read_ticket(boot_id), boot_id, process_ticks, path, fd)


def _renew(path: Path, boot_id: str, ticket: Ticket, process_ticks: int,
           witness_fd: int, previous: int | None, *, gateway: bool = False,
           epoch: str | None = None) -> int:
    # Byte 0 is the lifetime lock. Readers refuse byte 1 while a snapshot is
    # being replaced, so an update crossing the previous expiry cannot reopen
    # the epoch before the watcher notices and exits with both locks held.
    fcntl.lockf(witness_fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 1)
    sampled = read_boottime_ns()
    if previous is not None and sampled - previous >= MAX_READY_AGE_NS:
        raise WatchRefused("observation_watch_unavailable")
    _publish(path, boot_id, "ready", "unique_signed_observation_match",
             ticket=ticket, process_ticks=process_ticks, observed=sampled, gateway=gateway, epoch=epoch)
    expires_from = sampled if previous is None else previous
    if read_boottime_ns() - expires_from >= MAX_READY_AGE_NS:
        raise WatchRefused("observation_watch_unavailable")
    fcntl.lockf(witness_fd, fcntl.LOCK_UN, 1, 1)
    return sampled


def _publish_gateway_source(bridge: int, epoch: str) -> None:
    parent = GATEWAY_SOURCE.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or stat.S_IMODE(parent.st_mode) != 0o2750):
        raise WatchRefused("observation_watch_unavailable")
    source = dict(schema="azazel-edge/acquisition/v1", route="gateway", epoch=epoch,
                  ifindex=bridge, interface="br0")
    _replace(GATEWAY_SOURCE, json.dumps(source, separators=(",", ":")).encode() + b"\n", 0o640)


def _observe(ticket: Ticket, boot_id: str, process_ticks: int, path: Path,
             witness_fd: int, *, gateway: bool = False) -> None:
    admitted = False
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as links:
            links.bind((0, _RTMGRP_LINK))
            unit = GATEWAY_UNIT if gateway else EDGE_UNIT
            gateway_links = settle_gateway(ticket, links) if gateway else None
            selected = gateway_links.selected() if gateway_links is not None else resolve_indexes(ticket)
            epoch = str(uuid.uuid4()) if gateway else None
            last_positive = None
            while True:
                if inspect_grant_marker(unit) != ticket.marker:
                    raise WatchRefused("observation_watch_unavailable")
                if gateway:
                    if resolve_gateway(ticket) != gateway_links:
                        raise WatchRefused("observation_identity_changed")
                    check_events(links, selected, 0, gateway=gateway_links)
                else:
                    if resolve_indexes(ticket) != selected:
                        raise WatchRefused("observation_identity_changed")
                    check_events(links, selected, 0)
                if gateway and not admitted:
                    _publish_gateway_source(gateway_links.bridge, epoch)
                    check_events(links, selected, 0, gateway=gateway_links)
                last_positive = _renew(path, boot_id, ticket, process_ticks, witness_fd,
                                       last_positive, gateway=gateway, epoch=epoch)
                if not admitted:
                    notify_ready()
                    admitted = True
                notify_watchdog()
                if gateway:
                    check_events(links, selected, INTERVAL, gateway=gateway_links)
                else:
                    check_events(links, selected, INTERVAL)
    except Exception as exc:
        if not gateway:
            raise
        phase = "after_ready" if admitted else "before_ready"
        if isinstance(exc, WatchRefused):
            exc.phase = phase
            raise
        failure = WatchRefused("observation_watch_unavailable", detail="watch_failure")
        failure.phase = phase
        raise failure from exc


def _main(argv, *, gateway: bool) -> int:
    if (sys.argv[1:] if argv is None else argv):
        return 2
    try:
        boot_id = read_current_boot_id()
    except BootIdRefused:  # no positive projection without the kernel boot
        return 1
    try:
        if gateway:
            _watch(boot_id, path=GATEWAY_STATUS, gateway=True)
        else:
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
            _publish(GATEWAY_STATUS if gateway else STATUS, boot_id, state, reason,
                     gateway=gateway)
        except Exception:  # the old READY expires and also requires a live process
            pass
        # Only after handoff cleanup and negative publication. The journal
        # timestamp marks detection, never the exact beginning of lost data.
        suffix = ""
        if gateway:
            phase = getattr(exc, "phase", None)
            detail = getattr(exc, "detail", None)
            if phase not in ("before_ready", "after_ready"):
                phase = "unknown"
            if detail not in ("event_gap", "link_removed", "link_flags", "wan_carrier_lost",
                              "topology_change", "watch_failure"):
                detail = "unclassified"
            suffix = f" phase={phase} detail={detail}"
        try:
            print(f"Observation withdrawn: {reason}{suffix}", file=sys.stderr, flush=True)
        except (OSError, ValueError):
            pass
        return 1


def main(argv=None) -> int:
    return _main(argv, gateway=False)


def gateway_main(argv=None) -> int:
    return _main(argv, gateway=True)
