"""The operations service behind the operator console (ADR-0028, PR A).

In-process evidence only: the dispatch table, the ledger, the peer check on a
real Unix socket this test binds, the freshness rule, the fixed restart list,
the polkit rule's list, the profile pin and the UI's `/api/ops/` routes.

What none of this shows: what polkit and systemd decide for `azops` on a
real host, that `RestartUnit` restarts anything, or that the hostapd file on
the pilot is readable through group `azops`. Nothing here ran on hardware.
"""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from azazel_nexus.audit import AuditLedger, AuditUnavailable
from azazel_nexus_runtime import ops_contract, opsd
from azazel_nexus_runtime.ops_contract import (
    FRESH_LOGIN_S,
    GOVERNED_RESTARTABLE_UNITS,
    RESTARTABLE_UNITS,
    RESULT_SENTENCES_JA,
)

REPO = Path(__file__).resolve().parents[2]
POLKIT_RULE = REPO / "packaging" / "polkit-1" / "rules.d" / "50-azazel-opsd.rules"
CONTEXT = {"session": "0123456789abcdef", "login_age_s": 30}
UNIT = "azazel-edge-intaked.service"


class Calls:
    def __init__(self, answer="restart_requested"):
        self.answer, self.units = answer, []

    def __call__(self, unit):
        self.units.append(unit)
        return self.answer


def _service(tmp_path, *, restart=None, marker=lambda unit: True, ap=None, extra=()):
    ledger = AuditLedger(tmp_path / "ops.jsonl", private=True)
    restart = restart or Calls()
    verbs = [opsd.restart_verb(restart, marker),
             opsd.ap_verb(ap or (lambda: ("ap_not_configured", None))),
             opsd.records_verb(ledger), *extra]
    ids = iter(f"{n:016x}" for n in range(1, 100))
    service = opsd.OpsService(ledger=ledger, verbs={v.name: v for v in verbs},
                              clock=lambda: 1_800_000_000.0, request_id=lambda: next(ids))
    return service, ledger, restart


def _events(ledger):
    return [entry.event for entry in ledger]


# -- dispatch ----------------------------------------------------------------------


@pytest.mark.parametrize("document", [
    None, [], "service.restart", {},
    {"verb": "service.stop", "arguments": {"unit": UNIT}, "context": CONTEXT},
    {"verb": "shell", "arguments": {"command": "id"}, "context": CONTEXT},
    {"verb": "service.restart", "arguments": {}, "context": CONTEXT},
    {"verb": "service.restart", "arguments": {"unit": "azazel-activated.service"}, "context": CONTEXT},
    {"verb": "service.restart", "arguments": {"unit": "ssh.service"}, "context": CONTEXT},
    {"verb": "service.restart", "arguments": {"unit": UNIT, "mode": "fail"}, "context": CONTEXT},
    {"verb": "service.restart", "arguments": {"unit": [UNIT]}, "context": CONTEXT},
    {"verb": "service.restart", "arguments": [UNIT], "context": CONTEXT},
    {"verb": "ap.details", "arguments": {"path": "/etc/shadow"}, "context": CONTEXT},
    {"verb": "service.restart", "arguments": {"unit": UNIT}},
    {"verb": "service.restart", "arguments": {"unit": UNIT}, "context": {"session": "x"}},
    {"verb": "service.restart", "arguments": {"unit": UNIT},
     "context": {"session": "0123456789ABCDEF", "login_age_s": 1}},
    {"verb": "service.restart", "arguments": {"unit": UNIT},
     "context": {"session": CONTEXT["session"], "login_age_s": -1}},
    {"verb": "service.restart", "arguments": {"unit": UNIT},
     "context": {"session": CONTEXT["session"], "login_age_s": True}},
    {"verb": "service.restart", "arguments": {"unit": UNIT}, "context": CONTEXT, "as": "root"},
])
def test_a_request_outside_the_table_is_refused_and_nothing_is_done_or_written(tmp_path, document):
    service, ledger, restart = _service(tmp_path)
    assert service.handle(document) == {"code": "request_refused"}
    assert restart.units == []
    assert _events(ledger) == []


def test_the_production_table_is_exactly_the_contract():
    ledger = AuditLedger(Path("/nonexistent/ops.jsonl"))
    verbs = opsd.production_verbs(ledger)
    assert set(verbs) == set(ops_contract.VERBS)
    for name, verb in verbs.items():
        assert verb.fresh is ops_contract.VERBS[name]
    assert set(ops_contract.UI_ROUTES.values()) <= set(ops_contract.VERBS)


def test_a_restart_is_recorded_before_and_after_with_bounded_fields(tmp_path):
    service, ledger, restart = _service(tmp_path)
    reply = service.handle({"verb": "service.restart", "arguments": {"unit": UNIT},
                            "context": CONTEXT})
    assert reply == {"code": "restart_requested", "request_id": "0000000000000001"}
    assert restart.units == [UNIT]
    ledger.verify(require_terminated=True)
    request, result = _events(ledger)
    assert request == {"schema": "azazel-ops/v1", "event_type": "ops.request",
                       "at": "2027-01-15T08:00:00Z", "request_id": "0000000000000001",
                       "verb": "service.restart", "arguments": {"unit": UNIT},
                       "session": CONTEXT["session"], "login_age_s": 30}
    assert result == {"schema": "azazel-ops/v1", "event_type": "ops.result",
                      "at": "2027-01-15T08:00:00Z", "request_id": "0000000000000001",
                      "verb": "service.restart", "result": "restart_requested",
                      "exit_status": "ok"}
    assert os.stat(ledger.path).st_mode & 0o777 == 0o600


class BrokenLedger(AuditLedger):
    def __init__(self, path, fail_on):
        super().__init__(path, private=True)
        self.fail_on, self.calls = fail_on, 0

    def append(self, event, **kwargs):
        self.calls += 1
        if self.calls in self.fail_on:
            raise AuditUnavailable("disk full")
        return super().append(event, **kwargs)


def test_a_failed_first_append_refuses_the_operation(tmp_path):
    restart = Calls()
    ledger = BrokenLedger(tmp_path / "ops.jsonl", fail_on={1})
    service = opsd.OpsService(ledger=ledger, verbs={
        "service.restart": opsd.restart_verb(restart, lambda unit: True)})
    reply = service.handle({"verb": "service.restart", "arguments": {"unit": UNIT},
                            "context": CONTEXT})
    assert reply["code"] == "ledger_unavailable"
    assert restart.units == []


def test_a_failed_result_append_after_a_restart_says_so(tmp_path):
    restart = Calls()
    ledger = BrokenLedger(tmp_path / "ops.jsonl", fail_on={2})
    service = opsd.OpsService(ledger=ledger, verbs={
        "service.restart": opsd.restart_verb(restart, lambda unit: True)})
    reply = service.handle({"verb": "service.restart", "arguments": {"unit": UNIT},
                            "context": CONTEXT})
    assert reply["code"] == "done_not_recorded"
    assert restart.units == [UNIT]


def test_the_passphrase_is_never_recorded_and_is_withheld_when_its_showing_is_not(tmp_path):
    secret = "correct horse battery staple"
    details = lambda: ("ap_details_shown", {"ssid": "field-ap", "passphrase": secret,
                                            "security": "WPA2"})
    service, ledger, _ = _service(tmp_path, ap=details)
    reply = service.handle({"verb": "ap.details", "arguments": {}, "context": CONTEXT})
    assert reply["code"] == "ap_details_shown"
    assert reply["data"]["passphrase"] == secret
    raw = ledger.path.read_text(encoding="utf-8")
    assert secret not in raw and "passphrase" not in raw
    assert [e["result"] for e in _events(ledger) if e["event_type"] == "ops.result"] == [
        "ap_details_shown"]

    broken = BrokenLedger(tmp_path / "other.jsonl", fail_on={2})
    service = opsd.OpsService(ledger=broken, verbs={"ap.details": opsd.ap_verb(details)})
    reply = service.handle({"verb": "ap.details", "arguments": {}, "context": CONTEXT})
    assert reply == {"code": "ledger_unavailable", "request_id": reply["request_id"]}
    assert secret not in json.dumps(reply)


def test_no_session_id_or_token_reaches_the_ledger(tmp_path):
    """The UI sends only a keyed fingerprint; the service checks its shape."""
    service, ledger, _ = _service(tmp_path)
    for session in ("A" * 43, "x" * 16, "0123456789abcdef0"):
        reply = service.handle({"verb": "service.restart", "arguments": {"unit": UNIT},
                                "context": {"session": session, "login_age_s": 1}})
        assert reply == {"code": "request_refused"}
    assert _events(ledger) == []


def test_records_are_newest_first_with_allowlisted_fields_and_not_themselves_recorded(tmp_path):
    service, ledger, _ = _service(tmp_path)
    for _ in range(2):
        service.handle({"verb": "service.restart", "arguments": {"unit": UNIT},
                        "context": CONTEXT})
    before = len(_events(ledger))
    reply = service.handle({"verb": "records.recent", "arguments": {}, "context": CONTEXT})
    assert reply["code"] == "records_read"
    records = reply["data"]["records"]
    assert [r["request_id"] for r in records] == ["0000000000000002"] * 2 + ["0000000000000001"] * 2
    assert all(tuple(r) == ops_contract.RECORD_FIELDS for r in records)
    assert all(r["unit"] == UNIT for r in records)
    assert "session" not in json.dumps(records)
    assert len(_events(ledger)) == before


# -- the restart list ------------------------------------------------------------


def test_the_restart_list_is_fixed_and_excludes_what_must_not_be_restarted():
    from azazel_nexus.activation import ACTIVATION_CONTROLLER_UNIT
    from azazel_nexus_runtime.hardening import ALL_PROFILES, GRANT_MARKER_UNITS, OPS_UNIT, UI_UNIT

    assert isinstance(RESTARTABLE_UNITS, tuple)
    assert len(set(RESTARTABLE_UNITS)) == len(RESTARTABLE_UNITS)
    packaged = {p.unit for p in ALL_PROFILES}
    assert set(RESTARTABLE_UNITS) <= packaged
    for never in (ACTIVATION_CONTROLLER_UNIT, "azazel-auditd.service",
                  "azazel-auditd-loop.service", "azazel-commissiond.service",
                  "azazel-watchdog.service", "azazel-edge-core.service",
                  "azazel-edge-gateway.service", "azazel-edge-gateway-source.service",
                  "azazel-observation-watch.service",
                  "azazel-gateway-observation-watch.service",
                  "azazel-edge-probed.service", "azazel-edge-probe-preflight.service",
                  UI_UNIT, OPS_UNIT):
        assert never not in RESTARTABLE_UNITS, never
    # The governed ones are exactly those carrying a grant-marker condition.
    assert set(GOVERNED_RESTARTABLE_UNITS) == set(RESTARTABLE_UNITS) & set(GRANT_MARKER_UNITS)


def test_the_polkit_rule_lists_exactly_the_restart_list_and_only_restart():
    text = POLKIT_RULE.read_text(encoding="utf-8")
    listed = re.findall(r'^\s*"(azazel-[a-z-]+\.service)",?$', text, re.M)
    assert listed == list(RESTARTABLE_UNITS)
    assert 'subject.user !== "azops"' in text
    assert 'action.lookup("verb") === "restart"' in text
    assert text.count("polkit.Result.YES") == 1
    assert 'action.id !== "org.freedesktop.systemd1.manage-units"' in text
    installer = (REPO / "packaging" / "install.sh").read_text(encoding="utf-8")
    assert ('install -m 0644 "$HERE"/polkit-1/rules.d/50-azazel-opsd.rules '
            '"${DESTDIR:-}/usr/share/polkit-1/rules.d/50-azazel-opsd.rules"') in installer


def test_a_governed_unit_without_this_boot_s_grant_is_refused_before_the_bus(tmp_path):
    seen = []
    service, ledger, restart = _service(tmp_path, marker=lambda unit: seen.append(unit) or False)
    reply = service.handle({"verb": "service.restart", "arguments": {"unit": UNIT},
                            "context": CONTEXT})
    assert reply["code"] == "not_granted"
    assert seen == [UNIT] and restart.units == []
    assert _events(ledger)[-1]["exit_status"] == "refused"
    # An observer is not governed: no marker is asked for.
    seen.clear()
    reply = service.handle({"verb": "service.restart",
                            "arguments": {"unit": "azazel-units-observe.service"},
                            "context": CONTEXT})
    assert reply["code"] == "restart_requested" and seen == []


def test_the_restarter_refuses_a_unit_outside_the_list_without_connecting():
    from azazel_nexus_runtime.systemd_bus import UnitRestarter

    def connect():
        raise AssertionError("connected")

    restarter = UnitRestarter(connect)
    for unit in ("azazel-activated.service", "ssh.service", "", None, UNIT + " "):
        assert restarter(unit) == "unit_not_allowed"


class FakeSession:
    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.sent, self.closed = reply, error, [], False

    def _exchange(self, *call, **kwargs):
        self.sent.append(call)
        if self.error:
            raise self.error
        return self.reply

    def close(self):
        self.closed = True


def test_the_restarter_sends_one_restart_and_maps_every_failure_to_a_code():
    from azazel_nexus_runtime.systemd_bus import UnitRestarter, _Reply
    from azazel_nexus_runtime.units import UnitOperationFailed

    session = FakeSession(_Reply("o", ["/org/freedesktop/systemd1/job/42"]))
    assert UnitRestarter(lambda: session)(UNIT) == "restart_requested"
    assert session.sent == [("org.freedesktop.systemd1.Manager", "RestartUnit", "ss",
                             [UNIT, "replace"])]
    assert session.closed
    assert UnitRestarter(lambda: FakeSession(error=UnitOperationFailed("denied")))(UNIT) == (
        "restart_refused")
    assert UnitRestarter(lambda: FakeSession(_Reply("s", ["x"])))(UNIT) == "restart_refused"

    def no_bus():
        raise UnitOperationFailed("no bus")

    assert UnitRestarter(no_bus)(UNIT) == "bus_unavailable"


@pytest.mark.parametrize("call", [
    ("org.freedesktop.systemd1.Manager", "StopUnit", "ss", [UNIT, "replace"]),
    ("org.freedesktop.systemd1.Manager", "StartUnit", "ss", [UNIT, "replace"]),
    ("org.freedesktop.systemd1.Manager", "RestartUnit", "ss", ["azazel-activated.service", "replace"]),
    ("org.freedesktop.systemd1.Manager", "RestartUnit", "ss", [UNIT, "replace-irreversibly"]),
    ("org.freedesktop.systemd1.Manager", "RestartUnit", "ss", [UNIT]),
    ("org.freedesktop.systemd1.Manager", "MaskUnitFiles", "asbb", [[UNIT], True, True]),
    ("org.freedesktop.DBus.Properties", "Get", "ss", ["x", "y"]),
])
def test_the_restart_session_has_one_call_shape(call):
    from azazel_nexus_runtime.systemd_bus import _RestartSession
    from azazel_nexus_runtime.units import UnitOperationFailed

    session = object.__new__(_RestartSession)
    session._send = lambda *a, **k: pytest.fail("sent")
    with pytest.raises(UnitOperationFailed, match="restart session refused"):
        session._exchange(*call)


def test_the_controller_s_session_still_has_no_restart():
    from azazel_nexus_runtime.systemd_bus import SystemdBusSession
    from azazel_nexus_runtime.units import UnitOperationFailed

    session = object.__new__(SystemdBusSession)
    session._send = lambda *a, **k: pytest.fail("sent")
    with pytest.raises(UnitOperationFailed, match="refused a call shape"):
        session._exchange("org.freedesktop.systemd1.Manager", "RestartUnit", "ss",
                          [UNIT, "replace"])


# -- freshness (D4) ----------------------------------------------------------------


def test_a_fresh_only_verb_needs_a_login_within_fifteen_minutes(tmp_path):
    ran = []
    fresh = opsd.OpsVerb("test.fresh", True, lambda arguments: {},
                         lambda arguments: ran.append(1) or opsd.Outcome("restart_requested", "ok"))
    service, ledger, _ = _service(tmp_path, extra=(fresh,))
    old = {"session": CONTEXT["session"], "login_age_s": FRESH_LOGIN_S + 1}
    assert service.handle({"verb": "test.fresh", "arguments": {}, "context": old}) == {
        "code": "login_again"}
    assert ran == [] and _events(ledger) == []
    young = {"session": CONTEXT["session"], "login_age_s": FRESH_LOGIN_S}
    assert service.handle({"verb": "test.fresh", "arguments": {}, "context": young})[
        "code"] == "restart_requested"
    assert ran == [1]
    # A verb that is not fresh-only does not ask.
    assert service.handle({"verb": "service.restart", "arguments": {"unit": UNIT},
                           "context": old})["code"] == "restart_requested"
    assert FRESH_LOGIN_S == 900


# -- the access point ----------------------------------------------------------------


def _hostapd(tmp_path, text):
    path = tmp_path / "azazel-gateway.conf"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_ap_details_read_the_ssid_and_an_inline_passphrase(tmp_path, monkeypatch):
    monkeypatch.setattr(opsd, "_OWNER_UID", os.getuid())
    path = _hostapd(tmp_path, "interface=wlan9\nssid=field-ap\nwpa=2\nwpa_key_mgmt=WPA-PSK\n"
                              "wpa_passphrase=correct horse battery\n")
    assert opsd.read_ap_details(path) == ("ap_details_shown", {
        "ssid": "field-ap", "passphrase": "correct horse battery", "security": "WPA2"})


@pytest.mark.parametrize("text,code", [
    ("interface=wlan9\n", "ap_not_configured"),
    ("ssid=field-ap\n", "ap_no_passphrase"),
    ("ssid=field-ap\nwpa_psk_file=/etc/shadow\n", "ap_no_passphrase"),
    ("ssid=field-ap\nwpa_passphrase=" + "a" * 64 + "\n", "ap_no_passphrase"),
    ("ssid=field-ap\nwpa_passphrase=short\n", "ap_unreadable"),
    ("ssid=" + "x" * 33 + "\nwpa_passphrase=long enough\n", "ap_unreadable"),
])
def test_ap_details_refuse_what_cannot_be_shown(tmp_path, monkeypatch, text, code):
    monkeypatch.setattr(opsd, "_OWNER_UID", os.getuid())
    assert opsd.read_ap_details(_hostapd(tmp_path, text)) == (code, None)


def test_ap_details_refuse_a_link_a_foreign_owner_and_absence(tmp_path, monkeypatch):
    path = _hostapd(tmp_path, "ssid=field-ap\nwpa_passphrase=long enough\n")
    # Not root-owned (the test account owns it).
    if os.getuid() != 0:
        assert opsd.read_ap_details(path) == ("ap_unreadable", None)
    monkeypatch.setattr(opsd, "_OWNER_UID", os.getuid())
    link = tmp_path / "link.conf"
    link.symlink_to(path)
    assert opsd.read_ap_details(str(link)) == ("ap_unreadable", None)
    assert opsd.read_ap_details(str(tmp_path / "absent.conf")) == ("ap_not_configured", None)
    installer = (REPO / "packaging" / "install.sh").read_text(encoding="utf-8")
    assert f'HOSTAPD_CONF="${{DESTDIR:-}}{opsd.HOSTAPD_CONF}"' in installer
    assert 'chgrp azops "$HOSTAPD_CONF"' in installer and 'chmod 0640 "$HOSTAPD_CONF"' in installer


# -- the socket and its peer ---------------------------------------------------------


def test_only_the_ui_account_is_a_peer():
    assert opsd.peer_allowed(1234, 1234)
    assert not opsd.peer_allowed(1235, 1234)
    assert not opsd.peer_allowed(0, 1234)
    assert not opsd.peer_allowed(0, 0)


def _exchange(path, document):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(path))
        body = json.dumps(document).encode()
        client.sendall(struct.pack("!I", len(body)) + body)
        client.shutdown(socket.SHUT_WR)
        data = b""
        while chunk := client.recv(65536):
            data += chunk
    return json.loads(data[4:]) if data else None


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="SO_PEERCRED is Linux")
@pytest.mark.parametrize("allowed", [True, False])
def test_the_socket_answers_the_ui_account_and_nobody_else(tmp_path, allowed):
    path = tmp_path / "ops.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)
    service, ledger, restart = _service(tmp_path)
    ui_uid = os.getuid() if allowed else os.getuid() + 1
    served = threading.Event()

    def stop():
        return served.is_set()

    def one():
        connection, _ = listener.accept()
        with connection:
            opsd.serve_connection(connection, service, ui_uid)
        served.set()

    thread = threading.Thread(target=one, daemon=True)
    thread.start()
    try:
        reply = _exchange(path, {"verb": "service.restart", "arguments": {"unit": UNIT},
                                 "context": CONTEXT})
    except OSError:  # the refused peer's connection is closed unread
        reply = None
    thread.join(5)
    listener.close()
    if allowed:
        assert reply["code"] == "restart_requested" and restart.units == [UNIT]
    else:
        assert reply is None and restart.units == [] and _events(ledger) == []


def test_the_ui_client_speaks_the_service_s_frame(tmp_path):
    from azazel_nexus_runtime.ops_client import OpsClient

    path = tmp_path / "ops.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)
    service, _, restart = _service(tmp_path)

    def one():
        from azazel_nexus_runtime.transport import read_frame, send_frame

        connection, _ = listener.accept()
        with connection:
            connection.settimeout(5)
            send_frame(connection, service.handle(json.loads(read_frame(connection))))

    thread = threading.Thread(target=one, daemon=True)
    thread.start()
    reply = OpsClient(str(path)).request("service.restart", {"unit": UNIT}, CONTEXT)
    thread.join(5)
    listener.close()
    assert reply["code"] == "restart_requested" and restart.units == [UNIT]
    assert OpsClient(str(tmp_path / "absent.sock")).request("records.recent", {}, CONTEXT) == {
        "code": "ops_unavailable"}


def test_the_adopted_listener_must_be_the_declared_unix_socket(tmp_path):
    assert opsd.adopt_listener({}, os.getpid()) is None
    assert opsd.adopt_listener({"LISTEN_PID": "1", "LISTEN_FDS": "1"}, os.getpid()) is None
    assert opsd.adopt_listener({"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2"},
                               os.getpid()) is None


# -- the profile -------------------------------------------------------------------


def _ops_profile():
    from azazel_nexus_runtime.hardening import OPS_PROFILES

    (profile,) = OPS_PROFILES
    return profile


@pytest.mark.parametrize("change", [
    {"account": "root"},
    {"account": "azui"},
    {"supplementary_groups": ("azazel-operator",)},
    {"capability_bounding_set": ("CAP_DAC_OVERRIDE",)},
    {"address_families": ("AF_UNIX",)},
    {"read_write_paths": ("/var/lib/azazel/state/ops", "/var/lib/azazel/run/ops")},
    {"optional_read_write_paths": ("/var/lib/azazel/run/ui-login",)},
    {"extra": (("PrivateNetwork", "yes"),)},
    {"after": ()},
    {"requires": ("azazel-opsd.socket", "azazel-activated.service")},
    {"wanted_by": ("multi-user.target",)},
    {"conditions": (("ConditionPathExists", "/run/azazel-activation/granted/x"),)},
])
def test_the_operations_profile_is_pinned(change):
    with pytest.raises(ValueError):
        replace(_ops_profile(), **change)


@pytest.mark.parametrize("capabilities", [(), ("CAP_SYS_ADMIN",),
                                          ("CAP_NET_ADMIN", "CAP_SYS_ADMIN")])
def test_the_operations_service_holds_cap_net_admin_and_no_other(capabilities):
    # CAP_NET_ADMIN is the network roles' (PR B, test_opsd_netroles.py).
    with pytest.raises(ValueError):
        replace(_ops_profile(), capability_bounding_set=capabilities)


def test_azops_runs_no_other_unit():
    from azazel_nexus_runtime.hardening import PROFILES

    with pytest.raises(ValueError):
        replace(next(p for p in PROFILES if p.unit == UNIT), account="azops")


def test_the_operations_socket_is_the_ui_group_s_and_the_service_unprivileged():
    from azazel_nexus_runtime.hardening import render_ops_socket, render_unit

    socket_unit = render_ops_socket()
    for line in (f"ListenStream={ops_contract.OPS_SOCKET}", "SocketUser=azops",
                 "SocketGroup=azui", "SocketMode=0660", "Accept=no",
                 "Service=azazel-opsd.service", "Wants=azazel-opsd.service"):
        assert line in socket_unit.splitlines()
    # Started at boot through its own socket only: no other dependency line.
    assert [line for line in socket_unit.splitlines()
            if line.startswith(("Wants=", "Requires=", "BindsTo=", "After=", "Before="))] == [
        "Wants=azazel-opsd.service"]
    assert "ListenStream=127" not in socket_unit and "IPAddress" not in socket_unit
    service = render_unit(_ops_profile()).splitlines()
    for line in ("User=azops", "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
                 "CapabilityBoundingSet=CAP_NET_ADMIN", "AmbientCapabilities=CAP_NET_ADMIN",
                 "NoNewPrivileges=yes", "ReadWritePaths=/var/lib/azazel/state/ops",
                 "IPAddressDeny=any"):
        assert line in service
    assert not any(line.startswith(("SupplementaryGroups=", "ExecStartPre=", "AppArmorProfile="))
                   for line in service)
    from azazel_nexus.layout import spec_for

    directory = spec_for(ops_contract.OPS_SOCKET_DIRECTORY)
    assert (directory.mode, directory.owner, directory.group) == (0o710, "root", "azui")
    ledger = spec_for(ops_contract.OPS_STATE_DIRECTORY)
    assert (ledger.mode, ledger.owner) == (0o700, "azops")


def test_the_ui_still_joins_no_group_and_holds_no_capability():
    from azazel_nexus_runtime.hardening import UI_PROFILES

    (ui,) = UI_PROFILES
    assert ui.supplementary_groups == () and ui.capability_bounding_set == ()
    assert ui.address_families == ("AF_UNIX",)
    assert dict(ui.extra)["PrivateNetwork"] == "yes"


# -- result codes (D7) ---------------------------------------------------------------


_PRODUCED = (r'Outcome\("([a-z_]+)"', r'Result\("([a-z_]+)"', r'"code": "([a-z_]+)"', r'return "([a-z_]+)", None',
             r'code == "([a-z_]+)"', r'code in \("([a-z_]+)", "([a-z_]+)"\)')


def _codes_in(path):
    text = path.read_text(encoding="utf-8")
    found = set()
    for pattern in _PRODUCED:
        for match in re.findall(pattern, text, re.M):
            found.update(match if isinstance(match, tuple) else (match,))
    return found


def test_every_result_code_has_one_plain_sentence():
    for code, sentence in RESULT_SENTENCES_JA.items():
        assert re.fullmatch(r"[a-z_]+", code), code
        assert sentence.endswith("。") and sentence.count("。") == 1, code
        assert not re.search(r"[A-Za-z]", sentence), code
    produced = {
        "restart_requested", "ap_details_shown", "records_read", "login_again",
        "unit_not_allowed", "not_granted", "request_refused", "ledger_unavailable",
        "ops_unavailable", "demo_no_operations", "restart_refused", "bus_unavailable",
        "ap_not_configured", "ap_unreadable", "ap_no_passphrase", "done_not_recorded",
        "net_state_read", "net_plan_ready", "net_plan_blocked", "net_plan_changed",
        "net_pending", "net_tools_unavailable", "net_not_saved", "net_applied",
        "net_apply_failed", "net_apply_failed_unrestored", "net_confirmed",
        "net_confirm_too_late", "net_nothing_pending", "net_rolled_back",
        "net_rollback_failed", "net_reverted_by_reboot",
        "bw_state_read", "bw_saved", "bw_paused", "bw_resumed", "bw_saved_partly",
        "bw_saved_not_applied", "bw_device_unknown", "bw_unavailable", "bw_reapplied",
        "bw_reapply_failed"}
    # Re-commissioning's codes: every one `ops_recommission` answers
    # (test_opsd_recommission.py checks each is in the table).
    recommission = Path(opsd.ops_recommission.__file__).read_text(encoding="utf-8")
    produced |= set(re.findall(r'"(recommission_[a-z_]+)"', recommission))
    # M.I.O. settings' codes: every one `ops_mio` answers (test_opsd_mio.py).
    produced |= _codes_in(Path(opsd.ops_mio.__file__))
    assert produced == set(RESULT_SENTENCES_JA)
    # Every code the service, the UI's client and the UI produce is in the table.
    runtime = REPO / "runtime" / "src" / "azazel_nexus_runtime"
    restarter = (runtime / "systemd_bus.py").read_text(encoding="utf-8")
    restarter = restarter[restarter.index("class UnitRestarter"):]
    produced_here = (_codes_in(runtime / "opsd.py") | _codes_in(runtime / "ops_client.py")
                     | _codes_in(runtime / "ops_netroles.py")
                     | _codes_in(runtime / "ops_bandwidth.py") | _codes_in(runtime / "ops_mio.py")
                     | set(re.findall(r'return "([a-z_]+)"', restarter)))
    ui = (runtime / "ui_serve.py").read_text(encoding="utf-8")
    produced_here |= set(re.findall(r'_ops_body\(\{"code": "([a-z_]+)"\}\)', ui))
    assert produced_here and produced_here <= set(RESULT_SENTENCES_JA), (
        produced_here - set(RESULT_SENTENCES_JA))
    assert {"login_again", "demo_no_operations", "restart_requested", "ap_details_shown",
            "ledger_unavailable", "done_not_recorded", "ops_unavailable"} <= produced_here


# -- the UI's /api/ops/ routes ---------------------------------------------------------


class FakeOps:
    def __init__(self, reply=None):
        self.reply = reply or {"code": "restart_requested", "request_id": "0000000000000001"}
        self.calls = []

    def request(self, verb, arguments, context):
        self.calls.append((verb, arguments, context))
        return self.reply


class LiveDemo:
    """The demo read model, presented as a live source (ops are refused for a fixture)."""

    kind = "live"

    def __init__(self):
        from azazel_nexus_runtime import ui_serve
        from test_ui_serve import DEMO

        self._fixture = ui_serve.FixtureSource(DEMO)

    def read(self):
        return self._fixture.read()


@pytest.fixture
def console(tmp_path):
    from test_ui_serve import Harness

    harness = Harness(tmp_path, source=LiveDemo())
    harness.app.ops = FakeOps()
    yield harness
    harness.close()


def test_an_operation_needs_the_session_and_its_csrf_token(console):
    sid, csrf = console.login()
    cookie = f"azui_session={sid}"
    body = {"unit": UNIT}
    assert console.post("/api/ops/service-restart", body, token=csrf, cookie=None).status == 401
    for token in (None, "", console.login_token()):
        assert console.post("/api/ops/service-restart", body, token=token,
                            cookie=cookie).status == 403
    assert console.post("/api/ops/service-restart", body, token=csrf, cookie=cookie,
                        origin="http://evil.example").status == 403
    assert console.app.ops.calls == []
    response = console.post("/api/ops/service-restart", body, token=csrf, cookie=cookie)
    assert response.status == 200
    assert response.json() == {"code": "restart_requested",
                               "message": RESULT_SENTENCES_JA["restart_requested"],
                               "request_id": "0000000000000001"}
    ((verb, arguments, context),) = console.app.ops.calls
    assert (verb, arguments) == ("service.restart", body)
    assert set(context) == {"session", "login_age_s"} and context["login_age_s"] == 0
    assert re.fullmatch(r"[0-9a-f]{16}", context["session"])
    assert context["session"] not in (sid, csrf) and context["session"] not in sid


def test_only_the_listed_operation_routes_exist(console):
    sid, csrf = console.login()
    cookie = f"azui_session={sid}"
    for path in ("/api/ops/service-stop", "/api/ops/", "/api/ops/records",
                 "/api/ops/service.restart", "/api/ops/net-shell", "/api/ops/net-state"):
        assert console.post(path, {}, token=csrf, cookie=cookie).status == 404, path
    assert console.request("GET", "/api/ops/service-restart",
                           headers=[("Cookie", cookie)]).status == 404
    assert console.app.ops.calls == []


def test_a_saved_read_model_performs_no_operation(tmp_path):
    from test_ui_serve import Harness

    harness = Harness(tmp_path)
    harness.app.ops = FakeOps()
    try:
        sid, csrf = harness.login()
        response = harness.post("/api/ops/service-restart", {"unit": UNIT}, token=csrf,
                                cookie=f"azui_session={sid}")
        assert response.status == 409
        assert response.json()["code"] == "demo_no_operations"
        assert harness.app.ops.calls == []
    finally:
        harness.close()


def test_a_fresh_only_operation_asks_an_old_session_to_log_in_again(console, monkeypatch):
    monkeypatch.setitem(ops_contract.VERBS, "service.restart", True)
    sid, csrf = console.login()
    cookie = f"azui_session={sid}"
    # Keep the session alive (idle limit) while its login ages past 15 minutes.
    for _ in range(2):
        console.clock.advance(FRESH_LOGIN_S / 2 + 1)
        assert console.view(sid).status == 200
    response = console.post("/api/ops/service-restart", {"unit": UNIT}, token=csrf, cookie=cookie)
    assert response.status == 403
    assert response.json() == {"code": "login_again",
                               "message": RESULT_SENTENCES_JA["login_again"]}
    assert console.app.ops.calls == []
    # Logging in again is all it takes; the same press then goes through.
    sid, csrf = console.login()
    response = console.post("/api/ops/service-restart", {"unit": UNIT}, token=csrf,
                            cookie=f"azui_session={sid}")
    assert response.status == 200 and len(console.app.ops.calls) == 1


def test_a_young_session_is_not_asked_anything_more(console, monkeypatch):
    monkeypatch.setitem(ops_contract.VERBS, "service.restart", True)
    sid, csrf = console.login()
    console.clock.advance(FRESH_LOGIN_S // 2)
    assert console.view(sid).status == 200
    console.clock.advance(FRESH_LOGIN_S - 1 - FRESH_LOGIN_S // 2)
    response = console.post("/api/ops/service-restart", {"unit": UNIT}, token=csrf,
                            cookie=f"azui_session={sid}")
    assert response.status == 200
    assert console.app.ops.calls[0][2]["login_age_s"] == FRESH_LOGIN_S - 1


def test_the_joining_details_carry_a_qr_matrix_and_no_data_uri(console):
    console.app.ops = FakeOps({"code": "ap_details_shown", "request_id": "0000000000000002",
                               "data": {"ssid": "field-ap", "passphrase": "long enough",
                                        "security": "WPA2"}})
    sid, csrf = console.login()
    response = console.post("/api/ops/ap-details", {}, token=csrf, cookie=f"azui_session={sid}")
    assert response.status == 200
    data = response.json()["data"]
    assert (data["ssid"], data["passphrase"], data["security"]) == ("field-ap", "long enough", "WPA2")
    rows = data["qr_rows"]
    assert rows and all(len(row) == len(rows) and set(row) <= {"0", "1"} for row in rows)
    assert "data:" not in response.body.decode()


def test_the_records_are_read_through_the_service(console):
    console.app.ops = FakeOps({"code": "records_read", "data": {"records": []}})
    sid, _ = console.login()
    assert console.request("GET", "/api/ops/records").status == 401
    response = console.request("GET", "/api/ops/records", headers=[("Cookie", f"azui_session={sid}")])
    assert response.status == 200
    assert response.json() == {"code": "records_read",
                               "message": RESULT_SENTENCES_JA["records_read"],
                               "data": {"records": []}}
    assert console.app.ops.calls[0][:2] == ("records.recent", {})


def test_an_unreachable_service_is_one_code(console):
    console.app.ops = FakeOps({"code": "ops_unavailable"})
    sid, csrf = console.login()
    response = console.post("/api/ops/service-restart", {"unit": UNIT}, token=csrf,
                            cookie=f"azui_session={sid}")
    assert response.status == 503
    assert response.json() == {"code": "ops_unavailable",
                               "message": RESULT_SENTENCES_JA["ops_unavailable"]}


def test_the_ui_s_client_makes_only_a_unix_connection_to_the_fixed_path():
    """`ui_serve` still adopts its listener and makes no socket (test_runtime_boundary);
    the one connection the UI process makes is this module's, `AF_UNIX`, to
    `OPS_SOCKET`, and no request supplies the path."""
    import ast

    from azazel_nexus_runtime import ops_client, ui_serve

    tree = ast.parse(Path(ops_client.__file__).read_text(encoding="utf-8"))
    constructors = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute) and node.func.attr == "socket"]
    assert len(constructors) == 1
    assert ast.unparse(constructors[0].args[0]) == "socket.AF_UNIX"
    names = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert not names & {"AF_INET", "AF_INET6", "AF_PACKET", "bind", "listen",
                        "create_connection", "getaddrinfo"}
    assert ops_client.OpsClient().path == ops_contract.OPS_SOCKET
    source = Path(ui_serve.__file__).read_text(encoding="utf-8")
    assert "OpsClient(" not in source.replace("ops if ops is not None else OpsClient()", "")
