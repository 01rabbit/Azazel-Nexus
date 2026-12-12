"""`az-opsd`: the operations service behind the operator console (ADR-0028).

What it is
----------
The one process that performs what an operator presses in the console. The UI
(`az-ui`, account `azui`) stays unprivileged and passes each request here over
one local socket (D2). This service runs as its own account `azops`, not
root (D3). Its one capability is `CAP_NET_ADMIN`, for the network role verbs
(`ops_netroles`), with `AF_UNIX` and `AF_NETLINK` and the host's network
namespace; nothing else it does uses either. The bandwidth verbs
(`ops_bandwidth`) use the same capability for `/usr/sbin/tc` on the protected
LAN's bridge only. It performs a verb from a fixed
table (`VERBS` below, names in `ops_contract.VERBS`); each verb validates its
arguments and calls one fixed function. There is no shell, no command line,
no unit name or path taken from a request beyond a member of a fixed list;
the network verbs run `/usr/sbin/ip` and `/usr/sbin/nft` with argument
vectors built from validated interface names.

It writes one file outside its state leaf: the operator's M.I.O. settings
(`ops_mio`, ADR-0028 D6 c), in a setgid `azops:azmioadvice` directory the
advice unit reads. Those settings only narrow the root-owned model pins; this
service cannot write the pins, a digest or an external route.

Who may ask
-----------
`azazel-opsd.socket` (systemd) creates the socket `azops:azui 0660` in a
`root:azui 0710` directory: only a process whose group is `azui` can open it,
and `azui` is `az-ui`'s own primary group, which no other account joins. This
process then refuses any peer whose `SO_PEERCRED` uid is not `azui`'s --
root included. A session, its CSRF token and the freshness of its login are
checked by `az-ui`, which holds them; this service receives only a
fingerprint of the session and the age of its login, and refuses a fresh-only
verb when that age is over `FRESH_LOGIN_S` as well.

Every operation is recorded (D5)
--------------------------------
Before it acts it appends a hash-chained record (`ops.request`: request id,
verb, validated arguments, session fingerprint, login age) to
`ops_contract.OPS_LEDGER`, and after it acts another (`ops.result`: result
code, exit status). A failed first append refuses the operation and nothing
is done. A failed second append after a restart is reported as
`done_not_recorded`; for `ap.details`, the passphrase is withheld instead. A
request record with no result record means the service stopped in between.
The passphrase, a session id, a CSRF token or a login code is never written.

`records.recent` reads the newest records back for the console; it is not an
operation and is not itself recorded. Nor are `net.state` and `net.plan`,
which change nothing; `net.apply` records the plan's digest in its request
and the steps, the applied ruleset's digest and the previous tables' digests
in its result. Nor is `recommission.state`; `recommission.payload` is (the
payload's purpose and SHA-256, never its bytes), and so is every stage of a
re-commissioning run (`ops_recommission`): its stage, the payload SHA-256 the
operator signed and the SHA-256 of the pasted signature (never the
signature, never the payload), and the helper's answer.

A reboot stage of re-commissioning is finished between requests, too, once
this boot's activation pass has written its summary: an `ops.request` for
`recommission.next` with `{"stage", "reason": "boot"}` and no session, then
its `ops.result`.

The bandwidth limits an operator saved are put back between requests when
the DHCP leases move or the qdiscs are gone (`ops_bandwidth`, an unattended
`bw.set` with `reason: reconcile`, recorded only when something changed or a
new failure appeared).

The automatic revert of an unconfirmed network apply (`tick`, between
requests) is recorded the same way, with no session: an `ops.request` for
`net.rollback` with the reason, then its `ops.result`. It reverts even when
that first record cannot be written: the revert is the undo the apply's own
record already announced (its deadline), and leaving the node in an
unconfirmed state is the worse failure.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import pwd
import re
import secrets
import socket
import stat
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping, Optional

from azazel_nexus.audit import AuditChainBroken, AuditLedger, AuditUnavailable

from . import ops_bandwidth, ops_mio, ops_netroles, ops_recommission
from .ops_contract import (
    FRESH_LOGIN_S,
    GOVERNED_RESTARTABLE_UNITS,
    OPS_LEDGER,
    OPS_SOCKET,
    RECORD_FIELDS,
    RECORDS_LIMIT,
    RESTARTABLE_UNITS,
    VERBS as VERB_FRESHNESS,
)

__all__ = ["HOSTAPD_CONF", "OpsService", "OpsVerb", "bw_verbs", "main", "mio_verbs", "net_verbs",
           "peer_allowed", "read_ap_details", "read_ap_interface", "read_ap_status", "recommission_verbs"]

LISTEN_FD = 3
LEDGER_SCHEMA = "azazel-ops/v1"
#: The access point's configuration, as the gateway's network roles write it.
HOSTAPD_CONF = "/etc/hostapd/azazel-gateway.conf"
_HOSTAPD_MAX_BYTES = 64 * 1024
#: Who must own the hostapd file: root, which writes the network roles.
_OWNER_UID = 0
_SESSION = re.compile(r"[0-9a-f]{16}", re.ASCII)
#: Longer than any UI session can live (`ui_serve.SESSION_MAX_S`).
_MAX_LOGIN_AGE_S = 24 * 3600
_CONNECTION_TIMEOUT_S = 5.0
_ACCEPT_TIMEOUT_S = 0.5


def _log(code: str) -> None:
    """One fixed word per event to the journal. Never an argument or a secret."""
    print(f"az-opsd: {code}", file=sys.stderr, flush=True)


def _now_iso(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z")


class Invalid(Exception):
    """A request this service does not accept. Nothing was done."""


# -- who may ask -----------------------------------------------------------------


def peer_allowed(uid: int, ui_uid: int) -> bool:
    """Only `az-ui`'s account. Root is refused like anyone else."""
    return type(uid) is int and uid == ui_uid and uid != 0


#: Linux `SO_DOMAIN` and `SO_TYPE` (`asm-generic/socket.h`): what the kernel
#: says the descriptor is, rather than what the constructor was told.
_SO_DOMAIN = getattr(socket, "SO_DOMAIN", 39)
_SO_TYPE = getattr(socket, "SO_TYPE", 3)


def adopt_listener(environ, pid: int, expected_path: str = OPS_SOCKET):
    """The one `AF_UNIX` listener systemd passed (fd 3), checked; else `None`.

    The object is constructed as `AF_UNIX`; whether the descriptor really is
    a listening Unix stream socket bound to `expected_path` is then asked of
    the kernel, and anything else is refused.
    """

    if environ.get("LISTEN_PID") != str(pid) or environ.get("LISTEN_FDS") != "1":
        return None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM, fileno=LISTEN_FD)
    except OSError:
        return None
    try:
        if (sock.getsockopt(socket.SOL_SOCKET, _SO_DOMAIN) != socket.AF_UNIX
                or sock.getsockopt(socket.SOL_SOCKET, _SO_TYPE) != socket.SOCK_STREAM
                or not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
                or sock.getsockname() != expected_path):
            sock.detach()
            return None
    except OSError:
        sock.detach()
        return None
    for name in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        environ.pop(name, None)
    return sock


# -- the verbs -----------------------------------------------------------------


@dataclass(frozen=True)
class Outcome:
    code: str
    #: `ok`, `refused` (nothing changed) or `failed` (tried, did not happen).
    exit_status: str
    #: Returned to the UI only; never written to the ledger.
    data: Optional[dict] = None
    #: Written to the result record (`detail`); never returned, never a secret.
    record: Optional[dict] = None


@dataclass(frozen=True)
class OpsVerb:
    name: str
    #: Needs a login made within `FRESH_LOGIN_S` (ADR-0028 D4).
    fresh: bool
    validate: Callable[[Mapping], dict]
    run: Callable[[dict], Outcome]
    #: False only for the read-back of the records themselves.
    recorded: bool = True
    #: Data that must not reach the UI unless its showing is recorded.
    withhold_unrecorded: bool = False
    #: `run(arguments, request_id)`: the verb keeps the id with its own state.
    with_request_id: bool = False
    #: The arguments as the request record shows them, when that differs.
    recorded_arguments: Optional[Callable[[dict], dict]] = None


def _no_arguments(arguments: Mapping) -> dict:
    if arguments:
        raise Invalid("arguments")
    return {}


def _restart_arguments(arguments: Mapping) -> dict:
    unit = arguments.get("unit")
    if set(arguments) != {"unit"} or type(unit) is not str or unit not in RESTARTABLE_UNITS:
        raise Invalid("unit")
    return {"unit": unit}


def restart_verb(restart: Callable[[str], str],
                 marker_present: Callable[[str], bool]) -> OpsVerb:
    """`service.restart`: one unit of the fixed list, through systemd's D-Bus."""

    def run(arguments: dict) -> Outcome:
        unit = arguments["unit"]
        if unit in GOVERNED_RESTARTABLE_UNITS and not marker_present(unit):
            # Withheld by this boot's pass: restarting would stop it, and
            # systemd would skip the start. Refused before the bus.
            return Outcome("not_granted", "refused")
        code = restart(unit)
        if code == "restart_requested":
            return Outcome(code, "ok")
        if code == "unit_not_allowed":
            return Outcome(code, "refused")
        return Outcome(code if code in ("bus_unavailable", "restart_refused")
                       else "restart_refused", "failed")

    return OpsVerb("service.restart", VERB_FRESHNESS["service.restart"],
                   _restart_arguments, run)


def ap_verb(read: Callable[[], tuple[str, Optional[dict]]]) -> OpsVerb:
    """`ap.details`: what a phone needs to join the access point. Read-only."""

    def run(arguments: dict) -> Outcome:
        code, data = read()
        if code == "ap_details_shown":
            return Outcome(code, "ok", data)
        return Outcome(code, "refused")

    return OpsVerb("ap.details", VERB_FRESHNESS["ap.details"], _no_arguments, run,
                   withhold_unrecorded=True)


def records_verb(ledger: AuditLedger) -> OpsVerb:
    """`records.recent`: the newest records, allowlisted fields only."""

    def run(arguments: dict) -> Outcome:
        newest = collections.deque(maxlen=RECORDS_LIMIT)
        try:
            for entry in ledger:
                newest.append(entry.event)
        except (AuditChainBroken, AuditUnavailable, OSError):
            return Outcome("ledger_unavailable", "failed")
        units = {}
        for event in newest:
            arguments_seen = event.get("arguments")
            if isinstance(arguments_seen, dict) and type(event.get("request_id")) is str:
                units[event["request_id"]] = arguments_seen.get("unit")
        records = []
        for event in reversed(newest):
            unit = units.get(event.get("request_id"))
            row = {name: event.get(name) for name in RECORD_FIELDS if name != "unit"}
            row["unit"] = unit if unit in RESTARTABLE_UNITS else None
            records.append({name: row[name] for name in RECORD_FIELDS})
        return Outcome("records_read", "ok", {"records": records})

    return OpsVerb("records.recent", VERB_FRESHNESS["records.recent"], _no_arguments, run,
                   recorded=False)


def _net_roles_arguments(arguments: Mapping) -> dict:
    if set(arguments) != {"roles"}:
        raise Invalid("arguments")
    try:
        return {"roles": ops_netroles.validate_roles_argument(arguments["roles"])}
    except ops_netroles.NetInvalid:
        raise Invalid("roles") from None


def _net_apply_arguments(arguments: Mapping) -> dict:
    plan = arguments.get("plan")
    if (set(arguments) != {"roles", "plan"} or type(plan) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", plan)):
        raise Invalid("arguments")
    return {"roles": _net_roles_arguments({"roles": arguments["roles"]})["roles"], "plan": plan}


def _outcome(result: "ops_netroles.Result") -> Outcome:
    return Outcome(result.code, result.exit_status, result.data, result.record)


def net_verbs(net: "ops_netroles.NetRoles") -> list[OpsVerb]:
    """`net.state`, `net.plan`, `net.apply`, `net.confirm`, `net.rollback` (D6 a)."""

    return [
        OpsVerb("net.state", VERB_FRESHNESS["net.state"], _no_arguments,
                lambda arguments: _outcome(net.state(arguments)), recorded=False),
        OpsVerb("net.plan", VERB_FRESHNESS["net.plan"], _net_roles_arguments,
                lambda arguments: _outcome(net.plan(arguments)), recorded=False),
        OpsVerb("net.apply", VERB_FRESHNESS["net.apply"], _net_apply_arguments,
                lambda arguments, request_id: _outcome(net.apply(arguments, request_id)),
                with_request_id=True),
        OpsVerb("net.confirm", VERB_FRESHNESS["net.confirm"], _no_arguments,
                lambda arguments: _outcome(net.confirm(arguments))),
        OpsVerb("net.rollback", VERB_FRESHNESS["net.rollback"], _no_arguments,
                lambda arguments: _outcome(net.rollback(arguments))),
    ]


def _bw_set_arguments(arguments: Mapping) -> dict:
    try:
        return ops_bandwidth.validate_set_argument(arguments)
    except ops_bandwidth.BwInvalid:
        raise Invalid("arguments") from None


def bw_verbs(bw: "ops_bandwidth.Bandwidth") -> list[OpsVerb]:
    """`bw.state`, `bw.set` (D6 d, D8): limits an operator set, applied on `br0`."""

    return [
        OpsVerb("bw.state", VERB_FRESHNESS["bw.state"], _no_arguments,
                lambda arguments: _outcome(bw.state(arguments)), recorded=False),
        OpsVerb("bw.set", VERB_FRESHNESS["bw.set"], _bw_set_arguments,
                lambda arguments: _outcome(bw.set(arguments))),
    ]


def _recommission_arguments(check: Callable[[Mapping], dict]) -> Callable[[Mapping], dict]:
    def validate(arguments: Mapping) -> dict:
        try:
            return check(arguments)
        except ops_recommission.RecommissionInvalid:
            raise Invalid("arguments") from None

    return validate


def _without_signature(arguments: dict) -> dict:
    """The pasted signature is recorded by its SHA-256 only."""
    shown = {name: value for name, value in arguments.items() if name != "signature"}
    if "signature" in arguments:
        shown["signature_sha256"] = hashlib.sha256(
            bytes.fromhex(arguments["signature"])).hexdigest()
    return shown


def recommission_verbs(run: "ops_recommission.Recommission") -> list[OpsVerb]:
    """`recommission.state`, `.start`, `.next`, `.payload`, `.cancel` (D6 b)."""

    return [
        OpsVerb("recommission.state", VERB_FRESHNESS["recommission.state"], _no_arguments,
                lambda arguments: _outcome(run.state(arguments)), recorded=False),
        OpsVerb("recommission.start", VERB_FRESHNESS["recommission.start"],
                _recommission_arguments(ops_recommission.validate_mode),
                lambda arguments: _outcome(run.start(arguments))),
        OpsVerb("recommission.next", VERB_FRESHNESS["recommission.next"],
                _recommission_arguments(ops_recommission.validate_next),
                lambda arguments: _outcome(run.next(arguments)),
                recorded_arguments=_without_signature),
        # The payload is handed over only when its showing is recorded.
        OpsVerb("recommission.payload", VERB_FRESHNESS["recommission.payload"], _no_arguments,
                lambda arguments: _outcome(run.payload(arguments)), withhold_unrecorded=True),
        OpsVerb("recommission.cancel", VERB_FRESHNESS["recommission.cancel"], _no_arguments,
                lambda arguments: _outcome(run.cancel(arguments))),
    ]


def _mio_set_arguments(arguments: Mapping) -> dict:
    try:
        return ops_mio.validate_set(arguments)
    except ops_mio.MioInvalid:
        raise Invalid("arguments") from None


def mio_verbs(settings: "ops_mio.MioSettings") -> list[OpsVerb]:
    """`mio.settings.state`, `mio.settings.set` (D6 c, ADR-0030)."""

    return [
        OpsVerb("mio.settings.state", VERB_FRESHNESS["mio.settings.state"], _no_arguments,
                lambda arguments: _outcome(settings.state(arguments)), recorded=False),
        OpsVerb("mio.settings.set", VERB_FRESHNESS["mio.settings.set"], _mio_set_arguments,
                lambda arguments: _outcome(settings.set(arguments))),
    ]


# -- the access point ----------------------------------------------------------


def _security(conf: Mapping[str, str]) -> str:
    mgmt = conf.get("wpa_key_mgmt", "")
    if "SAE" in mgmt:
        return "WPA3/WPA2" if "WPA-PSK" in mgmt else "WPA3"
    if conf.get("wpa") in ("2", "3") or "WPA-PSK" in mgmt:
        return "WPA2"
    return "open"


def _read_hostapd(path: str) -> tuple[str, Optional[dict]]:
    """`(code, key -> value)` of the hostapd configuration, or a refusal code.

    The file must be a regular root-owned file (no symbolic link) of bounded
    size; `azops` reads it through its group (packaging sets `root:azops
    0640`).
    """

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return "ap_not_configured", None
    except OSError:
        return "ap_unreadable", None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != _OWNER_UID
                or info.st_size > _HOSTAPD_MAX_BYTES):
            return "ap_unreadable", None
        raw = os.read(fd, _HOSTAPD_MAX_BYTES + 1)
    except OSError:
        return "ap_unreadable", None
    finally:
        os.close(fd)
    if len(raw) > _HOSTAPD_MAX_BYTES:
        return "ap_unreadable", None
    conf: dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            conf[key] = value
    return "ok", conf


def read_ap_interface(path: str = HOSTAPD_CONF) -> Optional[str]:
    """The radio hostapd is configured for, or None (absent or unreadable)."""

    code, conf = _read_hostapd(path)
    if code != "ok":
        return None
    name = conf.get("interface", "")
    return name if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,14}", name) else None


def read_ap_status(path: str = HOSTAPD_CONF, sys_net: str = "/sys/class/net",
                   radio: Optional[Callable[[int], dict]] = None) -> dict:
    """What the console's access point card shows, for `net.state` (read-only).

    The SSID, the encryption from the hostapd configuration and the radio's
    mode, channel, width, power and station count from nl80211. Never the
    passphrase: that stays behind `ap.details`, which is recorded. The
    interface name is returned for `net.state` to match a device; it is not
    shown.
    """

    code, conf = _read_hostapd(path)
    if code != "ok":
        return {"state": code}
    if not conf.get("ssid") and not conf.get("interface"):
        return {"state": "ap_not_configured"}
    ssid = conf.get("ssid") or None
    if ssid is not None and (not 1 <= len(ssid.encode("utf-8")) <= 32 or any(ord(c) < 32 for c in ssid)):
        ssid = None
    name = conf.get("interface", "")
    name = name if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,14}", name) else None
    shown: Optional[dict] = None
    if name is not None:
        try:
            with open(os.path.join(sys_net, name, "ifindex"), "rb") as handle:
                index = int(handle.read(16).decode("ascii").strip())
            if radio is None:
                from .wireless_mode import read_ap_radio as radio
            shown = radio(index)
        except (OSError, ValueError):
            shown = None
    return {"state": "read", "interface": name, "ssid": ssid, "security": _security(conf), "radio": shown}


def read_ap_details(path: str = HOSTAPD_CONF) -> tuple[str, Optional[dict]]:
    """`(code, data)` from the access point's hostapd configuration.

    Only an inline `wpa_passphrase` is shown: a `wpa_psk_file` names
    another path, and this service does not follow a path a file supplies,
    and a 64-hex PSK is a derived key, not something a person can type.
    """

    code, conf = _read_hostapd(path)
    if code != "ok":
        return code, None
    ssid = conf.get("ssid")
    if not ssid:
        return "ap_not_configured", None
    if not 1 <= len(ssid.encode("utf-8")) <= 32 or any(ord(c) < 32 for c in ssid):
        return "ap_unreadable", None
    passphrase = conf.get("wpa_passphrase")
    if passphrase is None or re.fullmatch(r"[0-9a-fA-F]{64}", passphrase):
        return "ap_no_passphrase", None
    if not (8 <= len(passphrase) <= 63 and all(32 <= ord(c) < 127 for c in passphrase)):
        return "ap_unreadable", None
    return "ap_details_shown", {"ssid": ssid, "passphrase": passphrase,
                                "security": _security(conf)}


def marker_present(unit: str) -> bool:
    """Whether this boot's activation pass wrote `unit`'s grant marker."""
    from azazel_nexus.grant_marker import inspect_grant_marker

    return inspect_grant_marker(unit) is not None


# -- one request -----------------------------------------------------------------


class OpsService:
    """Dispatch, record, act, record. One request at a time."""

    def __init__(self, *, ledger: AuditLedger, verbs: Mapping[str, OpsVerb],
                 clock: Callable[[], float] = time.time,
                 request_id: Callable[[], str] = lambda: secrets.token_hex(8),
                 tickers: tuple[Callable[..., None], ...] = ()):
        self.ledger = ledger
        self.verbs = dict(verbs)
        self.clock = clock
        self.request_id = request_id
        #: Called between requests with `unattended` (the automatic revert).
        self.tickers = tickers

    def tick(self) -> None:
        for ticker in self.tickers:
            try:
                ticker(self.unattended)
            except Exception:  # noqa: BLE001 - the loop goes on; tried again next tick
                _log("tick_failed")

    def unattended(self, verb: str, arguments: dict, run: Callable[[], Outcome]) -> None:
        """An action no operator pressed (the automatic revert), recorded like one."""

        request_id = self.request_id()
        if not self._append({
                "schema": LEDGER_SCHEMA, "event_type": "ops.request",
                "at": _now_iso(self.clock()), "request_id": request_id,
                "verb": verb, "arguments": arguments, "session": None, "login_age_s": None}):
            _log("unattended_not_recorded")
        outcome = run()
        detail = {"detail": outcome.record} if outcome.record is not None else {}
        if not self._append({
                "schema": LEDGER_SCHEMA, "event_type": "ops.result",
                "at": _now_iso(self.clock()), "request_id": request_id,
                "verb": verb, "result": outcome.code,
                "exit_status": outcome.exit_status, **detail}):
            _log("result_not_recorded")

    @staticmethod
    def _context(value) -> tuple[str, int]:
        if not isinstance(value, dict) or set(value) != {"session", "login_age_s"}:
            raise Invalid("context")
        session, age = value["session"], value["login_age_s"]
        if (type(session) is not str or not _SESSION.fullmatch(session)
                or type(age) is not int or not 0 <= age <= _MAX_LOGIN_AGE_S):
            raise Invalid("context")
        return session, age

    def _append(self, event: dict) -> bool:
        try:
            self.ledger.append(event)
            return True
        except (AuditUnavailable, AuditChainBroken, OSError):
            return False

    def handle(self, document) -> dict:
        """The reply to one request document. Never raises for a bad request."""

        try:
            if not isinstance(document, dict) or set(document) - {"verb", "arguments", "context"}:
                raise Invalid("document")
            name = document.get("verb")
            verb = self.verbs.get(name) if type(name) is str else None
            if verb is None:
                raise Invalid("verb")
            arguments = document.get("arguments", {})
            if not isinstance(arguments, dict):
                raise Invalid("arguments")
            validated = verb.validate(arguments)
            session, login_age = self._context(document.get("context"))
        except Invalid:
            return {"code": "request_refused"}
        if verb.fresh and login_age > FRESH_LOGIN_S:
            return {"code": "login_again"}
        if not verb.recorded:
            outcome = verb.run(validated)
            return {"code": outcome.code, "data": outcome.data}

        request_id = self.request_id()
        if not self._append({
                "schema": LEDGER_SCHEMA, "event_type": "ops.request",
                "at": _now_iso(self.clock()), "request_id": request_id,
                "verb": verb.name,
                "arguments": (verb.recorded_arguments(validated) if verb.recorded_arguments
                              else validated),
                "session": session, "login_age_s": login_age}):
            _log("refused: ledger_unavailable")
            return {"code": "ledger_unavailable", "request_id": request_id}
        try:
            outcome = (verb.run(validated, request_id) if verb.with_request_id
                       else verb.run(validated))
        except Exception:  # noqa: BLE001 - recorded as a fixed result
            outcome = Outcome("request_refused", "failed")
        detail = {"detail": outcome.record} if outcome.record is not None else {}
        recorded = self._append({
            "schema": LEDGER_SCHEMA, "event_type": "ops.result",
            "at": _now_iso(self.clock()), "request_id": request_id,
            "verb": verb.name, "result": outcome.code,
            "exit_status": outcome.exit_status, **detail})
        if not recorded:
            _log("result_not_recorded")
            if verb.withhold_unrecorded:
                return {"code": "ledger_unavailable", "request_id": request_id}
            if outcome.exit_status == "ok":
                return {"code": "done_not_recorded", "request_id": request_id}
        reply = {"code": outcome.code, "request_id": request_id}
        if outcome.data is not None:
            reply["data"] = outcome.data
        return reply


def production_net_roles() -> "ops_netroles.NetRoles":
    return ops_netroles.NetRoles(ops_netroles.Host(ap_interface=read_ap_interface, ap_status=read_ap_status))


def production_bandwidth() -> "ops_bandwidth.Bandwidth":
    return ops_bandwidth.Bandwidth(ops_bandwidth.BwHost())


def production_recommission(ledger: AuditLedger) -> "ops_recommission.Recommission":
    """The run, with the root helper (ADR-0031 P1) and login1's reboot (Q3).

    A node whose helper is not installed (its program absent) keeps the
    refusal `recommission_helper_absent`, and the operator restarts by hand.
    """
    from .ops_recommission_systemd import SystemdHelper, production_reboot
    from .recommission_contract import HELPER_EXECUTABLE

    def events() -> list:
        return [entry.event for entry in ledger]

    installed = os.path.exists(HELPER_EXECUTABLE)
    return ops_recommission.Recommission(
        ledger_events=events, net_pending=lambda: os.path.lexists(ops_netroles.NET_PENDING),
        helper=SystemdHelper() if installed else None,
        reboot=production_reboot if installed else None)


def production_mio_settings() -> "ops_mio.MioSettings":
    return ops_mio.MioSettings(advice_granted=lambda: marker_present(ops_mio.ADVICE_UNIT))


def production_verbs(ledger: AuditLedger,
                     net: Optional["ops_netroles.NetRoles"] = None,
                     recommission: Optional["ops_recommission.Recommission"] = None,
                     bw: Optional["ops_bandwidth.Bandwidth"] = None,
                     ) -> dict[str, OpsVerb]:
    from .systemd_bus import UnitRestarter

    verbs = (restart_verb(UnitRestarter(), marker_present), ap_verb(read_ap_details),
             records_verb(ledger), *net_verbs(net or production_net_roles()),
             *recommission_verbs(recommission or production_recommission(ledger)),
             *bw_verbs(bw or production_bandwidth()),
             *mio_verbs(production_mio_settings()))
    return {verb.name: verb for verb in verbs}


# -- the socket ------------------------------------------------------------------


def serve_connection(connection, service: OpsService, ui_uid: int) -> None:
    """One request, one reply, then close."""

    from .principal import peer_credentials
    from .protocol import RequestRefused
    from .transport import read_frame, send_frame

    connection.settimeout(_CONNECTION_TIMEOUT_S)
    try:
        _, uid, _ = peer_credentials(connection)
    except OSError:
        _log("refused: peer_unknown")
        return
    if not peer_allowed(uid, ui_uid):
        _log("refused: peer_not_ui")
        return
    try:
        raw = read_frame(connection)
        document = json.loads(raw)
    except (RequestRefused, ValueError, UnicodeDecodeError):
        reply = {"code": "request_refused"}
    else:
        reply = service.handle(document)
    try:
        send_frame(connection, reply)
    except OSError:
        pass


def serve_listener(listener, service: OpsService, ui_uid: int,
                  stop: Callable[[], bool] = lambda: False) -> None:
    listener.settimeout(_ACCEPT_TIMEOUT_S)
    while not stop():
        service.tick()
        try:
            connection, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with connection:
            try:
                serve_connection(connection, service, ui_uid)
            except OSError:
                continue


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="az-opsd",
        description="Operations service for the operator console (ADR-0028). Serves only "
                    "the socket azazel-opsd.socket passes, and only az-ui's account.")
    parser.parse_args(argv)
    try:
        ui_uid = pwd.getpwnam("azui").pw_uid
    except KeyError:
        _log("refused: no_ui_account")
        return 2
    if os.geteuid() == 0:
        _log("refused: runs_as_root")
        return 2
    ledger = AuditLedger(Path(OPS_LEDGER), private=True)
    try:
        ledger.verify(require_terminated=True)
    except (AuditChainBroken, AuditUnavailable, OSError):
        # A broken chain is not continued: every operation would be refused
        # anyway, and the console says the service is unavailable.
        _log("refused: ledger_broken")
        return 2
    listener = adopt_listener(os.environ, os.getpid())
    if listener is None:
        _log("refused: no_inherited_listener")
        return 2
    net = production_net_roles()
    recommission = production_recommission(ledger)
    bw = production_bandwidth()
    service = OpsService(ledger=ledger, verbs=production_verbs(ledger, net, recommission, bw),
                         tickers=(net.tick, recommission.tick, bw.tick))
    # A pending apply from before a restart is reverted now if it is due
    # (or forgotten, after a reboot); otherwise at its deadline. A
    # re-commissioning run waiting for a reboot continues once this boot's
    # activation pass has run. The bandwidth limits an operator saved are
    # put on the LAN now.
    service.tick()
    _log("serving")
    try:
        serve_listener(listener, service, ui_uid)
    except KeyboardInterrupt:
        pass
    finally:
        listener.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
