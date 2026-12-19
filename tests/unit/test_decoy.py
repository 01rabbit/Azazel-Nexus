"""The Edge-directed decoy (ADR-0029), checked part by part.

What is tested here is the product's side: the units and their privileges,
the governance (off unless the lease names a unit, and only with a signed
gateway path), the decoy's answers and records, the table and delay it
asks the kernel for, the separation evidence, the WAN Suricata's rules and
the residue check's two sides. Nothing here ran on the target hardware; the
kernel, systemd and Edge's own acceptance are not exercised.
"""

from __future__ import annotations

import ast
import asyncio
import errno
import json
import os
import socket
import struct
import subprocess
import sys
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from azazel_nexus.activation import (
    CORE_UNITS, DECOY_UNITS as LIBRARY_DECOY_UNITS, ActivationLease, EdgeBaselineState,
    UnitTier,
)
from azazel_nexus.activation_approval_v2 import _V2_UNITS
from azazel_nexus.activation_policy import ACTIVATION_UNIT_ALLOWLIST
from azazel_nexus_runtime import decoy, decoy_contract as contract, decoy_evidence
from azazel_nexus_runtime import decoy_shape, retired_residue, wan_suricata
from azazel_nexus_runtime.activation_markers import GRANTABLE_UNITS
from azazel_nexus_runtime.hardening import (
    DECOY_UNIT_FILES, GRANT_MARKER_UNITS, PROFILES, SYSTEM_ACCOUNTS, render_unit,
)
from azazel_nexus_runtime.principal import DAEMON_ACCOUNTS, SERVICE_ACCOUNTS
from tools import retired_residue_live
from tools.retired_residue_live import LiveTools

REPO = Path(__file__).resolve().parents[2]
UNIT_DIR = REPO / "packaging" / "systemd"


def _profile(unit):
    return next(p for p in PROFILES if p.unit == unit)


def _settings(text: str) -> dict:
    found: dict = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            found.setdefault(key, []).append(value)
    return found


# -- names: none of the removed design's ----------------------------------


def test_no_name_is_one_the_residue_check_still_refuses():
    refused_units = set(retired_residue.DECEPTION.units)
    assert not set(contract.DECOY_UNITS + contract.DECOY_SOCKETS) & refused_units
    assert not set(contract.DECOY_ACCOUNTS) & set(retired_residue.DECEPTION.accounts)
    assert "azdecoy" not in contract.DECOY_ACCOUNTS
    executables = {Path(_profile(u).executable).name for u in contract.DECOY_UNITS}
    assert not {f"usr/libexec/azazel/{name}" for name in executables} & set(
        retired_residue.DECEPTION.paths)
    for path in (contract.RECORDS_DIRECTORY, contract.STATE_DIRECTORY, contract.SURICATA_STATE):
        assert path.lstrip("/") not in retired_residue.DECEPTION.paths


def test_the_library_and_the_runtime_name_the_same_units():
    assert set(LIBRARY_DECOY_UNITS) == set(contract.DECOY_UNITS)


# -- units: rendered, pinned, never root ------------------------------------


@pytest.mark.parametrize("unit", list(contract.DECOY_UNITS))
def test_each_service_file_is_the_rendered_declaration(unit):
    assert (UNIT_DIR / unit).read_text(encoding="utf-8") == render_unit(_profile(unit))


@pytest.mark.parametrize("unit,text", DECOY_UNIT_FILES)
def test_each_socket_file_is_the_rendered_declaration(unit, text):
    assert (UNIT_DIR / unit).read_text(encoding="utf-8") == text


@pytest.mark.parametrize("unit,account,bounding,families,private", [
    (contract.DECOY_UNIT, "azlure", "", "AF_UNIX", True),
    (contract.SHAPE_UNIT, "azdecoyshape", "CAP_NET_ADMIN", "AF_UNIX AF_NETLINK", False),
    (contract.SURICATA_UNIT, "azwanids", "CAP_NET_RAW CAP_NET_ADMIN",
     "AF_UNIX AF_NETLINK AF_PACKET", False),
    (contract.EVIDENCE_UNIT, "azdecoyproof", "", "AF_UNIX", True),
])
def test_each_part_holds_exactly_its_named_privilege(unit, account, bounding, families, private):
    settings = _settings((UNIT_DIR / unit).read_text(encoding="utf-8"))
    assert settings["User"] == [account]
    assert settings["CapabilityBoundingSet"] == [bounding]
    assert settings["AmbientCapabilities"] == [bounding]
    assert settings["RestrictAddressFamilies"] == [families]
    assert settings.get("PrivateNetwork") == (["yes"] if private else None)
    assert "SupplementaryGroups" not in settings
    assert settings["NoNewPrivileges"] == ["yes"]
    assert settings["IPAddressDeny"] == ["any"]
    assert "AppArmorProfile" not in settings
    assert "CAP_SYS_ADMIN" not in bounding
    assert not any(key.startswith("ExecStart") and key != "ExecStart" for key in settings)
    # Governed: this boot's grant marker, after and requiring the controller.
    assert settings["ConditionPathExists"] == [f"/run/azazel-activation/granted/{unit}"]
    assert "azazel-activated.service" in settings["Requires"]
    assert "azazel-activated.service" in settings["After"]


def test_the_decoy_answers_only_the_sockets_systemd_passes_it():
    settings = _settings((UNIT_DIR / contract.DECOY_UNIT).read_text(encoding="utf-8"))
    assert settings["Sockets"] == ["azazel-decoy-ssh.socket azazel-decoy-http.socket"]
    assert set(contract.DECOY_SOCKETS) | {contract.SHAPE_UNIT} <= set(settings["Requires"])
    for unit, port, name in ((contract.SSH_SOCKET, 12222, "ssh"),
                             (contract.HTTP_SOCKET, 18080, "http")):
        socket_settings = _settings((UNIT_DIR / unit).read_text(encoding="utf-8"))
        assert socket_settings["ListenStream"] == [str(port)]
        assert socket_settings["FileDescriptorName"] == [name]
        assert socket_settings["Service"] == [contract.DECOY_UNIT]
        assert socket_settings["ConditionPathExists"] == [
            f"/run/azazel-activation/granted/{contract.DECOY_UNIT}"]
        assert "WantedBy" not in socket_settings


@pytest.mark.parametrize("unit", list(contract.DECOY_SOCKETS))
def test_each_socket_waits_for_the_pass_before_its_condition(unit):
    """Pilot 2026-12-12: the decoy's `Requires=` started its sockets before the pass.

    Their condition then failed (no marker yet), the sockets were skipped,
    which does not fail `Requires=`, and the decoy started later without its
    listeners ("refused: listeners"). Ordered after the controller, the
    condition is evaluated only once the pass has written or withheld the
    marker. The default `Before=sockets.target` would close a cycle through
    the controller's `After=basic.target`, so default dependencies are off
    and the shutdown pair is explicit.
    """

    settings = _settings((UNIT_DIR / unit).read_text(encoding="utf-8"))
    assert settings["After"] == ["azazel-activated.service"]
    assert settings["DefaultDependencies"] == ["no"]
    assert settings["Before"] == ["shutdown.target"]
    assert settings["Conflicts"] == ["shutdown.target"]
    # Ordering only: the socket neither pulls the controller in nor binds to it.
    assert "Requires" not in settings and "BindsTo" not in settings and "Wants" not in settings
    assert settings["ConditionPathExists"] == [
        f"/run/azazel-activation/granted/{contract.DECOY_UNIT}"]
    # The controller is not ordered after anything the socket is before.
    controller = _settings((UNIT_DIR / "azazel-activated.service").read_text(encoding="utf-8"))
    assert "sockets.target" not in controller.get("After", [])
    assert unit not in controller.get("After", []) + controller.get("Requires", [])


@pytest.mark.parametrize("unit", list(contract.DECOY_UNITS))
@pytest.mark.parametrize("change", [
    {"account": "root"},
    {"capability_bounding_set": ("CAP_SYS_ADMIN",)},
    {"capability_bounding_set": ("CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_DAC_OVERRIDE")},
    {"supplementary_groups": ("azazel-operator",)},
    {"address_families": ("AF_UNIX", "AF_INET")},
    {"read_write_paths": ("/var/lib/azazel/edge-core",)},
    {"requires": (), "after": ()},
    {"conditions": ()},
], ids=["root", "sys-admin", "wider", "group", "inet", "writes", "unbound", "ungranted"])
def test_a_wider_declaration_of_any_part_is_refused(unit, change):
    with pytest.raises(ValueError):
        replace(_profile(unit), **change)


def test_privatenetwork_cannot_be_dropped_from_the_decoy_or_added_to_the_shaper():
    decoy_profile = _profile(contract.DECOY_UNIT)
    with pytest.raises(ValueError):
        replace(decoy_profile, extra=tuple(kv for kv in decoy_profile.extra
                                           if kv[0] != "PrivateNetwork"))
    shaper = _profile(contract.SHAPE_UNIT)
    with pytest.raises(ValueError):
        replace(shaper, extra=shaper.extra + (("PrivateNetwork", "yes"),))


def test_another_unit_cannot_take_net_admin_or_af_packet():
    intake = _profile("azazel-edge-intaked.service")
    with pytest.raises(ValueError, match="CAP_NET_ADMIN"):
        replace(intake, capability_bounding_set=("CAP_NET_ADMIN",))
    with pytest.raises(ValueError):
        replace(intake, address_families=("AF_UNIX", "AF_PACKET"))


def test_a_decoy_account_cannot_run_another_unit():
    with pytest.raises(ValueError):
        replace(_profile("azazel-edge-intaked.service"), account="azlure")


def test_the_accounts_are_created_and_are_never_operators():
    for account in contract.DECOY_ACCOUNTS:
        assert account in SYSTEM_ACCOUNTS
        assert account in DAEMON_ACCOUNTS
        assert account not in SERVICE_ACCOUNTS
    installer = (REPO / "packaging" / "install.sh").read_text(encoding="utf-8")
    for account in contract.DECOY_ACCOUNTS:
        assert f" {account}" in installer


# -- governance: off by default, a lease names each unit, gateway only ------


def test_every_part_is_grantable_only_through_the_lease():
    definitions = {d.name: d for d in CORE_UNITS}
    for unit in contract.DECOY_UNITS:
        assert definitions[unit].tier is UnitTier.EDGE_BASELINE
        assert definitions[unit].account == _profile(unit).account
        assert unit in GRANTABLE_UNITS
        assert unit in GRANT_MARKER_UNITS
        assert unit in ACTIVATION_UNIT_ALLOWLIST
        assert unit in _V2_UNITS
    preset = (REPO / "packaging" / "azazel-nexus.preset").read_text(encoding="utf-8")
    for unit in contract.DECOY_UNITS:
        assert f"disable {unit}" in preset.splitlines()
        assert f"enable {unit}" not in preset


def _controller(tmp_path):
    from test_activation import _controller as controller
    return controller(tmp_path)


def test_without_a_signed_gateway_path_no_decoy_part_is_granted(tmp_path):
    from test_activation import ACTOR, NOW, _lease

    controller, units, _, _ = _controller(tmp_path)
    edge = EdgeBaselineState(True, True, True, True, True)
    outcome = controller.activate(now=NOW, actor=ACTOR, lease=_lease(), edge=edge)
    assert "azazel-edge-core.service" in outcome.granted
    for unit in contract.DECOY_UNITS:
        assert unit in outcome.withheld
        verdict = next(v for v in outcome.verdicts if v.unit == unit)
        assert verdict.reason.startswith("gateway_topology_unverified")


def test_without_an_edge_no_decoy_part_is_granted(tmp_path):
    from test_activation import ACTOR, NOW, _lease

    controller, _, _, _ = _controller(tmp_path)
    outcome = controller.activate(now=NOW, actor=ACTOR, lease=_lease(), edge=None)
    for unit in contract.DECOY_UNITS:
        assert unit in outcome.withheld


def test_a_policy_that_does_not_name_the_decoy_does_not_grant_it():
    """D8: the pass scope is the policy's units; the first-light policy has none of these."""

    from azazel_nexus.activation_policy import ActivationPolicy

    fields = ActivationPolicy.__dataclass_fields__
    assert "units" in fields
    runbook = (REPO / "docs/hil-runbooks/activation-rehearsal.md").read_text(encoding="utf-8")
    for unit in contract.DECOY_UNITS:
        assert unit not in runbook


# -- the decoy: answers, records, never a password -------------------------


class _Writer:
    def __init__(self, port):
        self.port = port
        self.data = b""
        self.closed = False

    def get_extra_info(self, name):
        return {"sockname": ("0.0.0.0", self.port), "peername": ("198.51.100.7", 40000),
                "socket": None}.get(name)

    def write(self, data):
        self.data += data

    async def drain(self):
        return None

    def close(self):
        self.closed = True


def _run_decoy(tmp_path, service, port, payload, *, clock=lambda: 1_800_000_000.0):
    recorder = decoy.Recorder(tmp_path, clock=clock)
    instance = decoy.Decoy(recorder, connection_seconds=2, clock=clock)

    async def go():
        reader = asyncio.StreamReader()
        reader.feed_data(payload)
        reader.feed_eof()
        writer = _Writer(port)
        await instance.handle(reader, writer, service)
        return writer

    writer = asyncio.run(go())
    lines = []
    for path in sorted(tmp_path.glob("*.jsonl")):
        lines += [json.loads(line) for line in path.read_text().splitlines()]
    return writer, lines


def test_a_login_post_records_the_username_and_only_the_password_length(tmp_path):
    body = b"username=admin&password=hunter2secret"
    request = (b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n\r\n" + body)
    writer, records = _run_decoy(tmp_path, "http", 18080, request)
    assert writer.data.startswith(b"HTTP/1.1 401 Unauthorized")
    assert len(records) == 1
    record = records[0]
    assert record == {
        "schema": decoy.RECORD_SCHEMA, "at": "2027-01-15T08:00:00Z", "service": "http",
        "port": 18080, "outcome": "login_refused", "username": "admin",
        "password_len": len("hunter2secret"),
    }
    raw = b"".join(path.read_bytes() for path in tmp_path.glob("*.jsonl"))
    assert b"hunter2secret" not in raw
    assert b"198.51.100.7" not in raw


def test_a_basic_authorization_is_recorded_the_same_way(tmp_path):
    import base64
    token = base64.b64encode(b"root:toor").decode()
    request = f"GET / HTTP/1.1\r\nAuthorization: Basic {token}\r\n\r\n".encode()
    writer, records = _run_decoy(tmp_path, "http", 18080, request)
    assert records[0]["username"] == "root" and records[0]["password_len"] == 4
    assert records[0]["outcome"] == "login_refused"
    assert b"toor" not in b"".join(p.read_bytes() for p in tmp_path.glob("*.jsonl"))


def test_a_get_serves_the_login_page(tmp_path):
    writer, records = _run_decoy(tmp_path, "http", 18080, b"GET / HTTP/1.1\r\n\r\n")
    assert writer.data.startswith(b"HTTP/1.1 200 OK") and b"Router Admin" in writer.data
    assert records[0]["outcome"] == "page_served" and records[0]["username"] is None


def test_the_username_is_escaped_and_bounded(tmp_path):
    body = b"username=" + b"%0A%1B" + b"a" * 200 + b"&password=x"
    request = (b"POST /login HTTP/1.1\r\nContent-Length: " + str(len(body)).encode()
               + b"\r\n\r\n" + body)
    _, records = _run_decoy(tmp_path, "http", 18080, request)
    username = records[0]["username"]
    assert username.startswith("\\x0a\\x1b") and len(username) <= decoy.USERNAME_MAX


def _ssh_decoy(tmp_path, client, *, connection_seconds=5.0):
    """Serve the SSH listener on loopback, run `client(port)` on a thread, return the records."""

    import threading
    records_dir = tmp_path / "records"
    state = tmp_path / "state"
    records_dir.mkdir()
    state.mkdir(mode=0o700)
    host_key = decoy.load_host_key(state)
    instance = decoy.Decoy(decoy.Recorder(records_dir), host_key,
                           connection_seconds=connection_seconds)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    outcome = {}

    async def go():
        stop = asyncio.Event()
        server = asyncio.ensure_future(instance.serve([(listener, "ssh")], stop))

        def run():
            try:
                outcome["value"] = client(port)
            except BaseException as exc:  # surfaced below
                outcome["error"] = exc
        thread = threading.Thread(target=run)
        thread.start()
        while thread.is_alive():
            await asyncio.sleep(0.05)
        for _ in range(200):
            if list(records_dir.glob("*.jsonl")):
                break
            await asyncio.sleep(0.05)
        stop.set()
        await server

    asyncio.run(go())
    listener.close()
    if "error" in outcome:
        raise outcome["error"]
    lines = []
    for path in sorted(records_dir.glob("*.jsonl")):
        lines += [json.loads(line) for line in path.read_text().splitlines()]
    raw = b"".join(path.read_bytes() for path in records_dir.glob("*.jsonl"))
    return outcome.get("value"), lines, raw, host_key


def test_ssh_completes_a_real_handshake_and_refuses_every_password(tmp_path):
    import paramiko

    def client(port):
        transport = paramiko.Transport(("127.0.0.1", port))
        try:
            transport.start_client(timeout=5)
            seen = (transport.remote_version, transport.get_remote_server_key().asbytes())
            refused = []
            # Like OpenSSH, one connection keeps one username; a scanner
            # trying another opens another connection.
            for user, password in (("root", "hunter2secret"), ("root", "pässwörd")):
                try:
                    transport.auth_password(user, password)
                except paramiko.AuthenticationException:
                    refused.append(user)
            assert not transport.is_authenticated()
            return seen, refused
        finally:
            transport.close()

    value, records, raw, host_key = _ssh_decoy(tmp_path, client)
    (banner, server_key), refused = value
    assert banner == decoy.SSH_BANNER == "SSH-2.0-OpenSSH_10.0p2 Debian-7"
    assert server_key == host_key.asbytes()
    assert refused == ["root", "root"]
    assert len(records) == 1
    record = records[0]
    assert record["service"] == "ssh" and record["outcome"] == "login_refused"
    assert record["attempts"] == [{"username": "root", "password_len": 13},
                                  {"username": "root", "password_len": len("pässwörd".encode())}]
    assert record["username"] == "root" and record["password_len"] == 10
    assert b"hunter2secret" not in raw and "pässwörd".encode() not in raw
    assert b"127.0.0.1" not in raw


def test_an_ssh_client_that_never_speaks_ssh_is_recorded_without_credentials(tmp_path):
    def client(port):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            banner = conn.recv(256)
            conn.sendall(b"GET / HTTP/1.0\r\n\r\n")
            try:
                conn.recv(256)
            except OSError:
                pass
            return banner

    banner, records, raw, _ = _ssh_decoy(tmp_path, client)
    assert banner.startswith(decoy.SSH_BANNER.encode() + b"\r\n")
    assert records[0]["outcome"] in ("handshake_failed", "handshake_dropped", "closed")
    assert records[0]["username"] is None and records[0]["password_len"] is None
    assert "attempts" not in records[0]


def test_the_ssh_refuser_opens_no_channel_and_keeps_no_password():
    import paramiko
    attempts = []
    refuser = decoy._Refuser(attempts)
    assert refuser.get_allowed_auths("root") == "password"
    assert refuser.check_auth_none("root") == paramiko.AUTH_FAILED
    assert refuser.check_auth_publickey("root", None) == paramiko.AUTH_FAILED
    for _ in range(decoy.SSH_MAX_TRIES + 3):
        assert refuser.check_auth_password("ro\not", b"\xff\xfe") == paramiko.AUTH_FAILED
    assert attempts[0] == {"username": "ro\\x0aot", "password_len": 2}
    assert len(attempts) == decoy.SSH_MAX_TRIES
    for kind in ("session", "direct-tcpip", "x11", "forwarded-tcpip"):
        assert refuser.check_channel_request(kind, 1) == (
            paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)
    assert not hasattr(refuser, "password")


def test_the_host_key_is_made_once_and_kept_private(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    first = decoy.load_host_key(state)
    path = state / contract.HOST_KEY_NAME
    assert path.stat().st_mode & 0o777 == 0o600
    assert not (state / (contract.HOST_KEY_NAME + ".new")).exists()
    assert decoy.load_host_key(state).asbytes() == first.asbytes()
    assert first.get_name() == "ecdsa-sha2-nistp256"


def test_a_host_key_others_can_read_is_refused(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    decoy.load_host_key(state)
    (state / contract.HOST_KEY_NAME).chmod(0o640)
    with pytest.raises(ValueError):
        decoy.load_host_key(state)


def test_a_host_key_symlink_is_refused(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    decoy.load_host_key(elsewhere)
    (state / contract.HOST_KEY_NAME).symlink_to(elsewhere / contract.HOST_KEY_NAME)
    with pytest.raises(OSError):
        decoy.load_host_key(state)


def test_ssh_over_its_concurrency_is_answered_with_nothing(tmp_path):
    instance = decoy.Decoy(decoy.Recorder(tmp_path), object())
    instance.ssh_active = decoy.SSH_MAX_CONCURRENT
    left, right = socket.socketpair()

    async def go():
        await instance.handle_ssh(left, ("198.51.100.7", 40000))

    asyncio.run(go())
    right.settimeout(1)
    assert right.recv(64) == b""
    right.close()
    record = json.loads(next(tmp_path.glob("*.jsonl")).read_text())
    assert record["outcome"] == "rate_limited"
    assert decoy.SSH_MAX_CONCURRENT + 1 < 16  # TasksMax


def test_paramiko_never_logs_to_the_journal():
    import logging
    decoy._quiet_paramiko()
    log = logging.getLogger("paramiko")
    assert log.propagate is False
    assert any(isinstance(h, logging.NullHandler) for h in log.handlers)


def test_an_oversized_request_is_cut(tmp_path):
    _, records = _run_decoy(tmp_path, "http", 18080, b"GET /" + b"a" * 8000)
    assert records[0]["outcome"] == "oversize"


def test_a_source_over_its_rate_is_answered_with_nothing(tmp_path):
    recorder = decoy.Recorder(tmp_path)
    instance = decoy.Decoy(recorder, rate=decoy.RateLimit(per_minute=1))

    async def go():
        results = []
        for _ in range(2):
            reader = asyncio.StreamReader()
            reader.feed_data(b"GET / HTTP/1.1\r\n\r\n")
            reader.feed_eof()
            writer = _Writer(18080)
            await instance.handle(reader, writer, "http")
            results.append(writer.data)
        return results

    first, second = asyncio.run(go())
    assert first and second == b""


def test_records_older_than_thirty_days_are_removed(tmp_path):
    now = datetime(2027, 3, 31, 12, tzinfo=timezone.utc).timestamp()
    for day in ("2027-03-01", "2027-03-02", "2027-03-31", "2027-02-27"):
        (tmp_path / f"{day}.jsonl").write_text("{}\n")
    (tmp_path / "notes.txt").write_text("kept")
    removed = decoy.prune(tmp_path, now)
    assert removed == ["2027-02-27.jsonl", "2027-03-01.jsonl"]
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "2027-03-02.jsonl", "2027-03-31.jsonl", "notes.txt"]
    assert contract.RECORD_RETENTION_DAYS == 30


def test_the_recorder_prunes_at_each_new_day(tmp_path):
    (tmp_path / "2020-01-01.jsonl").write_text("{}\n")
    recorder = decoy.Recorder(tmp_path, clock=lambda: 1_800_000_000.0)
    recorder.write({"schema": decoy.RECORD_SCHEMA})
    assert not (tmp_path / "2020-01-01.jsonl").exists()
    assert (tmp_path / "2027-01-15.jsonl").is_file()
    assert (tmp_path / "2027-01-15.jsonl").stat().st_mode & 0o007 == 0


@pytest.mark.parametrize("environ", [
    {},
    {"LISTEN_PID": "1", "LISTEN_FDS": "2", "LISTEN_FDNAMES": "ssh:http"},
    {"LISTEN_PID": "SELF", "LISTEN_FDS": "1", "LISTEN_FDNAMES": "ssh"},
    {"LISTEN_PID": "SELF", "LISTEN_FDS": "2", "LISTEN_FDNAMES": "ssh:telnet"},
], ids=["none", "other-pid", "one", "unknown-name"])
def test_the_decoy_refuses_any_but_its_two_listeners(environ):
    environ = {k: (str(os.getpid()) if v == "SELF" else v) for k, v in environ.items()}
    with pytest.raises(ValueError):
        decoy.inherited_listeners(environ)


def test_the_original_port_is_read_from_conntrack_when_the_kernel_has_it():
    class Sock:
        def getsockopt(self, level, option, size):
            assert option == decoy.SO_ORIGINAL_DST
            return struct.pack("!HH4s8x", 2, 22, bytes([203, 0, 113, 1]))

    assert decoy._original_port(Sock()) == 22
    assert decoy._original_port(None) is None


# -- the table and the delay ------------------------------------------------


ROUTE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "lan0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    "wan1\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n"
    "wan0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
)


def test_the_wan_is_the_lowest_metric_default_route():
    assert decoy_shape.default_route_interface(ROUTE) == "wan0"
    with pytest.raises(decoy_shape.ShapeRefused):
        decoy_shape.default_route_interface(ROUTE.splitlines()[0] + "\n")
    with pytest.raises(decoy_shape.ShapeRefused):
        decoy_shape.default_route_interface(ROUTE.replace("wan0", "bad;name"))


def test_the_ruleset_marks_only_decoy_replies_on_natted_flows():
    text = decoy_shape.nft_ruleset("wan0")
    assert text.startswith("table inet azazel_decoy\ndelete table inet azazel_decoy\n")
    assert f'comment "{contract.NFT_TABLE_COMMENT}"' in text
    assert "chain contact_police" in text and "chain reply_mark" in text
    assert ('oifname "wan0" tcp sport { 12222, 18080 } ct status dnat ct direction reply'
            " meta mark set 0x2e") in text
    assert "tcp dport { 12222, 18080 } ct status & dnat != dnat drop" in text
    assert "ct mark" not in text
    assert "redirect" not in text and "dnat to" not in text


def test_the_delay_filters_only_the_mark_under_a_root_this_unit_owns():
    commands = decoy_shape.tc_setup_commands("wan0")
    flat = [" ".join(c) for c in commands]
    assert any("netem delay 650ms 120ms distribution normal" in c for c in flat)
    assert any("classid 1:20 htb rate 64kbit ceil 64kbit" in c for c in flat)
    assert any("handle 0x2e fw flowid 1:20" in c for c in flat)
    assert any("root handle 1: htb default 10" in c for c in flat)
    assert all(c[0] == decoy_shape.TC for c in commands)


class FakeHost:
    def __init__(self, *, root_kind="fq_codel", tables="", table_json="", fail=()):
        self.calls = []
        self.root_kind = root_kind
        self.tables = tables
        self.table_json = table_json
        self.fail = set(fail)

    def __call__(self, argv, stdin):
        self.calls.append((tuple(argv), stdin))
        key = " ".join(argv[1:3])
        if key in self.fail:
            raise decoy_shape.ShapeRefused("command_failed")
        if argv[0] == decoy_shape.IP:
            return "2: wan0    inet 192.0.2.10/24 brd 192.0.2.255 scope global wan0\n"
        if argv[1:3] == ("qdisc", "show"):
            return f"qdisc {self.root_kind} 0: root refcnt 2\n"
        if argv[1:3] == ("list", "tables"):
            return self.tables
        if argv[1:3] == ("-j", "list"):
            return self.table_json
        return ""


def _shape_main(tmp_path, host):
    route = tmp_path / "route"
    route.write_text(ROUTE)
    (tmp_path / "rt").mkdir(exist_ok=True)
    events = []
    code = decoy_shape.main([], run=host, route_file=route, wan_file=tmp_path / "rt" / "wan.json",
                            ready=lambda: events.append("ready"),
                            wait=lambda: events.append("wait"))
    return code, events


def test_setup_then_teardown_of_exactly_what_was_set_up(tmp_path):
    host = FakeHost()
    code, events = _shape_main(tmp_path, host)
    assert code == 0 and events == ["ready", "wait"]
    argvs = [c[0] for c in host.calls]
    load = argvs.index((decoy_shape.NFT, "-f", "-"))
    assert host.calls[load][1] == decoy_shape.nft_ruleset("wan0")
    assert argvs[-2] == (decoy_shape.NFT, "-f", "-")
    assert host.calls[-2][1] == "delete table inet azazel_decoy\n"
    assert argvs[-1] == (decoy_shape.TC, "qdisc", "del", "dev", "wan0", "root")
    wan = json.loads((tmp_path / "rt" / "wan.json").read_text())
    assert wan == {"interface": "wan0", "ipv4": "192.0.2.10", "decoy_ports": [12222, 18080]}


def test_a_root_qdisc_someone_configured_is_refused_and_left_alone(tmp_path):
    host = FakeHost(root_kind="htb")
    code, events = _shape_main(tmp_path, host)
    assert code == 1 and events == []
    assert not any(c[0][:2] == (decoy_shape.TC, "qdisc") and "del" in c[0] for c in host.calls)
    assert not any(c[0] == (decoy_shape.NFT, "-f", "-") for c in host.calls)


OWN_TABLE = json.dumps({"nftables": [
    {"metainfo": {"version": "1.1.3", "json_schema_version": 1}},
    {"table": {"family": "inet", "name": "azazel_decoy", "handle": 7,
               "comment": contract.NFT_TABLE_COMMENT}},
    {"chain": {"family": "inet", "table": "azazel_decoy", "name": "contact_police",
               "handle": 1}},
    {"chain": {"family": "inet", "table": "azazel_decoy", "name": "reply_mark", "handle": 2}},
]})
#: The removed design's table (ADR-0012): four chains and no comment.
OLD_TABLE = json.dumps({"nftables": [
    {"metainfo": {"version": "1.0.6", "json_schema_version": 1}},
    {"table": {"family": "inet", "name": "azazel_decoy", "handle": 3}},
    *({"chain": {"family": "inet", "table": "azazel_decoy", "name": n, "handle": i}}
      for i, n in enumerate(("forward", "input", "output", "postrouting"))),
]})


def test_a_table_of_the_name_that_is_not_ours_is_refused_never_replaced(tmp_path):
    host = FakeHost(tables="table inet azazel_decoy\n", table_json=OLD_TABLE)
    code, _ = _shape_main(tmp_path, host)
    assert code == 1
    assert not any(c[0] == (decoy_shape.NFT, "-f", "-") for c in host.calls)
    assert not any("del" in c[0] for c in host.calls)


def test_our_own_table_from_an_earlier_run_is_replaced(tmp_path):
    host = FakeHost(tables="table inet azazel_decoy\n", table_json=OWN_TABLE)
    code, _ = _shape_main(tmp_path, host)
    assert code == 0


def test_a_failed_load_removes_nothing_it_did_not_create(tmp_path):
    host = FakeHost(fail={"-f -"})
    code, _ = _shape_main(tmp_path, host)
    assert code == 1
    assert not any("del" in c[0] for c in host.calls)
    assert not (tmp_path / "rt" / "wan.json").exists()


@pytest.mark.parametrize("document, own", [
    (OWN_TABLE, True),
    (OLD_TABLE, False),
    (OWN_TABLE.replace(contract.NFT_TABLE_COMMENT, "something else"), False),
    (OWN_TABLE.replace('"reply_mark"', '"postrouting"'), False),
    (json.dumps({"nftables": json.loads(OWN_TABLE)["nftables"] + [
        {"chain": {"family": "inet", "table": "azazel_decoy", "name": "extra"}}]}), False),
    ("not json", False),
    ("[]", False),
], ids=["own", "old", "comment", "chains", "extra-chain", "garbage", "shape"])
def test_only_this_products_table_is_recognised_as_its_own(document, own):
    assert contract.is_own_table(document) is own


def test_the_shaper_runs_only_its_three_tools_without_a_shell():
    source = (REPO / "runtime/src/azazel_nexus_runtime/decoy_shape.py").read_text()
    tree = ast.parse(source)
    runs = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute) and n.func.attr == "run"
            and isinstance(n.func.value, ast.Name) and n.func.value.id == "subprocess"]
    assert len(runs) == 1
    assert not any(k.arg == "shell" for k in runs[0].keywords)
    with pytest.raises(decoy_shape.ShapeRefused):
        decoy_shape._run(["/bin/sh", "-c", "true"])


# -- the separation evidence -------------------------------------------------


NET_DEV = ("Inter-|   Receive\n face |bytes\n"
           "    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
HOST_DEV = NET_DEV + "  wan0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
TCP = ("  sl  local_address rem_address   st\n"
       "   0: 00000000:2FBE 00000000:0000 0A 00000000:00000000\n")
TCP6 = ("  sl  local_address rem_address   st\n"
        "   0: 00000000000000000000000000000000:46A0 00000000000000000000000000000000:0000 0A x\n"
        "   1: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 01 x\n")


BOOT = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


def _proc(tmp_path, *, decoy_dev=NET_DEV, tcp=TCP, tcp6=TCP6, decoy_uid=990, running=True):
    proc = tmp_path / "proc"
    (proc / "1" / "net").mkdir(parents=True)
    (proc / "1" / "status").write_text("Name:\tsystemd\nUid:\t0\t0\t0\t0\n")
    (proc / "1" / "net" / "dev").write_text(HOST_DEV)
    (proc / "1" / "net" / "tcp").write_text(tcp)
    (proc / "1" / "net" / "tcp6").write_text(tcp6)
    if running:
        (proc / "4242" / "net").mkdir(parents=True)
        (proc / "4242" / "status").write_text(f"Name:\taz-decoy\nState:\tS (sleeping)\nUid:\t{decoy_uid}\t{decoy_uid}\t{decoy_uid}\t{decoy_uid}\n")
        (proc / "4242" / "net" / "dev").write_text(decoy_dev)
    wan = tmp_path / "wan.json"
    wan.write_text(json.dumps({"interface": "wan0", "ipv4": "192.0.2.10"}))
    return {"proc": proc, "wan_file": wan, "decoy_uid": 990}


def test_evidence_is_written_only_when_separation_and_listeners_hold(tmp_path):
    args = _proc(tmp_path)
    out = tmp_path / "evidence.json"
    reason = decoy_evidence.refresh(out=out, clock=lambda: 1000.0, boot_id=lambda: BOOT,
                                    **args)
    assert reason == "holds"
    record = json.loads(out.read_text())
    assert record["schema"] == "azazel-edge/decoy-separation/v1"
    assert record["boot_id"] == BOOT and record["decoy_ports"] == [12222, 18080]
    assert record["separation"] == "network_namespace"
    assert oct(out.stat().st_mode & 0o777) == "0o644"


@pytest.mark.parametrize("change, reason", [
    ({"decoy_dev": HOST_DEV}, "decoy_not_separated"),
    ({"running": False}, "decoy_not_running"),
    ({"tcp": TCP.replace(" 0A ", " 01 ")}, "decoy_ports_not_listening"),
    ({"decoy_uid": 991}, "decoy_not_running"),
], ids=["shares-host-network", "not-running", "port-closed", "other-account"])
def test_evidence_is_withdrawn_when_anything_fails(tmp_path, change, reason):
    args = _proc(tmp_path, **change)
    out = tmp_path / "evidence.json"
    out.write_text("{}")
    assert decoy_evidence.refresh(out=out, boot_id=lambda: BOOT, **args) == reason
    assert not out.exists()


def test_evidence_without_the_shaping_unit_is_withdrawn(tmp_path):
    args = _proc(tmp_path)
    args["wan_file"].unlink()
    out = tmp_path / "evidence.json"
    out.write_text("{}")
    assert decoy_evidence.refresh(out=out, **args) == "shape_not_ready"
    assert not out.exists()


class _Sysctl:
    """A procfs sysctl file: like the kernel, a large read count is ENOMEM."""

    def __init__(self, content: bytes):
        self.content = content
        self.counts = []

    def __call__(self, path, mode):
        assert mode == "rb"
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        self.counts.append(n)
        if n < 0 or n > 4096:
            raise OSError(errno.ENOMEM, "Cannot allocate memory")
        return self.content[:n]


def test_the_boot_id_is_read_with_a_small_count():
    sysctl = _Sysctl(BOOT.encode() + b"\n")
    assert decoy_evidence._boot_id(opener=sysctl) == BOOT
    assert sysctl.counts and all(0 < n <= 4096 for n in sysctl.counts)


def test_the_large_procfs_reader_fails_on_a_sysctl_as_on_the_pilot():
    with pytest.raises(OSError):
        _Sysctl(BOOT.encode())(None, "rb").read(decoy_evidence._READ_LIMIT + 1)


@pytest.mark.parametrize("content", [
    b"", b"not-a-boot-id\n", BOOT.upper().encode() + b"\n", b"b" * 32 + b"\n",
    BOOT.encode() + b"\n" + b"x" * 64, b"\xff" * 37,
], ids=["empty", "garbage", "uppercase", "no-dashes", "too-long", "not-ascii"])
def test_a_boot_id_that_is_not_one_is_none(content):
    assert decoy_evidence._boot_id(opener=_Sysctl(content)) is None


def test_an_unreadable_boot_id_is_none(tmp_path):
    def refuse(path, mode):
        raise OSError(errno.ENOMEM, "Cannot allocate memory")
    assert decoy_evidence._boot_id(opener=refuse) is None
    assert decoy_evidence._boot_id(tmp_path / "absent") is None


@pytest.mark.parametrize("boot_id", [lambda: None, lambda: "b" * 32],
                         ids=["unreadable", "not-a-uuid"])
def test_evidence_without_this_boots_id_is_withdrawn_with_its_own_reason(tmp_path, boot_id):
    args = _proc(tmp_path)
    out = tmp_path / "evidence.json"
    out.write_text("{}")
    assert decoy_evidence.refresh(out=out, boot_id=boot_id, **args) == "boot_id_unreadable"
    assert not out.exists()


def test_evidence_is_written_when_the_boot_id_file_answers_only_small_reads(
        tmp_path, monkeypatch):
    sysctl = _Sysctl(BOOT.encode() + b"\n")
    real = decoy_evidence._boot_id
    monkeypatch.setattr(decoy_evidence, "_boot_id", lambda: real(opener=sysctl))
    args = _proc(tmp_path)
    out = tmp_path / "evidence.json"
    assert decoy_evidence.refresh(out=out, clock=lambda: 1000.0, **args) == "holds"
    assert json.loads(out.read_text())["boot_id"] == BOOT


def test_the_evidence_check_opens_no_socket_and_runs_nothing():
    source = (REPO / "runtime/src/azazel_nexus_runtime/decoy_evidence.py").read_text()
    for word in ("import socket", "subprocess", "execv", ".connect(", "create_connection"):
        assert word not in source


def test_the_listener_table_parser_reads_both_families():
    assert decoy_evidence.listening_ports(TCP, TCP6) == {12222, 18080}


# -- the WAN Suricata --------------------------------------------------------


def test_the_rules_are_the_three_signatures_and_the_silent_scanner_mark():
    sids = sorted(int(part.split(":")[1]) for line in wan_suricata.WAN_RULES.splitlines()
                  if line.startswith("alert") for part in line.split("; ")
                  if part.startswith("sid:"))
    assert sids == [9100001, 9100002, 9100003, 9100010]
    for line in wan_suricata.WAN_RULES.splitlines():
        if "sid:9100010" in line:
            assert "noalert" in line
        elif line.startswith("alert"):
            assert "priority:2" in line
    for verb in ("drop", "reject", "pass "):
        assert not any(line.startswith(verb) for line in wan_suricata.WAN_RULES.splitlines())


def test_the_configuration_varies_only_by_the_wan(tmp_path):
    config = wan_suricata.render_config("wan0", "192.0.2.10")
    assert 'HOME_NET: "[192.0.2.10/32]"' in config
    assert "  - interface: wan0" in config
    assert "default-log-dir: /var/lib/azazel/wan-suricata/" in config
    assert "unix-command:\n  enabled: no" in config
    for bad in (("wan0\n- x", "192.0.2.10"), ("wan0", "999.1.1.1"), ("wan0", "a")):
        with pytest.raises(ValueError):
            wan_suricata.render_config(*bad)


def test_suricata_is_started_with_one_fixed_argv(tmp_path):
    wan = tmp_path / "wan.json"
    wan.write_text(json.dumps({"interface": "wan0", "ipv4": "192.0.2.10"}))
    runtime, state = tmp_path / "rt", tmp_path / "state"
    runtime.mkdir()
    state.mkdir()
    (state / "eve.json").write_bytes(b"x" * 10)
    seen = []
    code = wan_suricata.main([], execute=lambda path, argv: seen.append((path, argv)),
                             wan_file=wan, runtime=runtime, state=state)
    assert code == 0
    assert seen == [("/usr/bin/suricata",
                     ["/usr/bin/suricata", "-c", f"{runtime}/suricata.yaml", "--af-packet"])]
    assert (runtime / "wan.rules").read_text() == wan_suricata.WAN_RULES
    assert (state / "eve.json").exists()


def test_a_large_eve_file_is_rotated_once(tmp_path):
    (tmp_path / "eve.json").write_bytes(b"x" * 20)
    assert wan_suricata.rotate_eve(tmp_path, limit=10)
    assert (tmp_path / "eve.json.1").exists() and not (tmp_path / "eve.json").exists()


def test_without_the_wan_file_suricata_does_not_start(tmp_path):
    seen = []
    code = wan_suricata.main([], execute=lambda *a: seen.append(a),
                             wan_file=tmp_path / "missing", runtime=tmp_path, state=tmp_path)
    assert code == 1 and seen == []


# -- Edge's configuration: a file for Edge, never a request ------------------


def test_the_packaged_redirect_policy_is_the_owners_choice():
    import yaml
    policy = yaml.safe_load((REPO / "packaging/decoy/edge-redirect-policy.yaml").read_text())
    redirect = policy["redirect_policy"]
    assert redirect["prepared_ports"] == contract.REDIRECT_PORTS == {80: 18080, 8080: 18080}
    assert redirect["enabled"] is True
    assert redirect["unsupported_port_action"] == "notify"
    assert redirect["high_risk_unsupported_port_action"] == "notify"
    assert "scan_burst_action" not in redirect
    assert contract.SSH_PORT not in redirect["prepared_ports"].values()
    assert set(contract.DECOY_PORTS) == {12222, 18080}
    assert redirect["decoy_separation_evidence_path"] == contract.EVIDENCE_FILE
    assert redirect["decoy_evidence_max_age_sec"] == 600


def test_nothing_in_nexus_asks_edge_to_redirect():
    for module in ("decoy.py", "decoy_shape.py", "decoy_evidence.py", "wan_suricata.py",
                   "decoy_contract.py"):
        source = (REPO / "runtime/src/azazel_nexus_runtime" / module).read_text()
        assert "edge-intake.sock" not in source
        assert "azazel_edge " not in source
        assert "AZAZEL_DEFENSE_ENFORCE" not in source
    for profile in PROFILES:
        assert ("Environment", "AZAZEL_DEFENSE_ENFORCE=true") not in profile.extra


# -- residue (D7): ours is accepted, the removed design is still refused -----


def _touch(root: Path, relative: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()


def test_this_products_installed_decoy_is_not_residue(tmp_path):
    for unit in contract.DECOY_UNITS + contract.DECOY_SOCKETS:
        _touch(tmp_path, f"etc/systemd/system/{unit}")
        _touch(tmp_path, f"run/azazel-activation/granted/{unit}")
        _touch(tmp_path, f"sys/fs/cgroup/system.slice/{unit}")
    for name in ("az-decoy", "az-decoy-shape", "az-wan-suricata", "az-decoy-evidence"):
        _touch(tmp_path, f"usr/libexec/azazel/{name}")
    for path in (contract.RECORDS_DIRECTORY, contract.STATE_DIRECTORY, contract.SURICATA_STATE,
                 contract.SHAPE_RUNTIME,
                 contract.EVIDENCE_RUNTIME, "/etc/azazel/decoy"):
        (tmp_path / path.lstrip("/")).mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc").mkdir(exist_ok=True)
    (tmp_path / "etc/passwd").write_text("".join(
        f"{a}:x:99{i}:99{i}::/nonexistent:/usr/sbin/nologin\n"
        for i, a in enumerate(contract.DECOY_ACCOUNTS)))
    assert retired_residue.residue_of(retired_residue.DECEPTION, tmp_path) == ()
    retired_residue.require_no_deception(tmp_path)


@pytest.mark.parametrize("relative", [
    "run/netns/azazel-decoy", "etc/apparmor.d/azazel-decoyd",
    "usr/lib/systemd/system/azazel-decoy-netd.service",
])
def test_the_removed_designs_residue_beside_ours_is_still_refused(tmp_path, relative):
    _touch(tmp_path, f"etc/systemd/system/{contract.DECOY_UNIT}")
    _touch(tmp_path, relative)
    assert retired_residue.residue_of(retired_residue.DECEPTION, tmp_path) == (relative,)
    with pytest.raises(RuntimeError):
        retired_residue.require_no_deception(tmp_path)


def test_the_azdecoy_account_beside_ours_is_still_refused(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/passwd").write_text("azlure:x:1:1::/:/bin/false\nazdecoy:x:2:2::/:/bin/false\n")
    assert retired_residue.residue_of(retired_residue.DECEPTION, tmp_path) == ("account:azdecoy",)


def test_our_table_persisted_in_a_firewall_configuration_is_still_refused(tmp_path):
    """The product never persists its table; a configuration that would load
    one at boot is someone else's, and is refused as before."""
    _touch(tmp_path, "etc/nftables.conf")
    (tmp_path / "etc/nftables.conf").write_text(decoy_shape.nft_ruleset("wan0"))
    assert retired_residue.residue_of(retired_residue.DECEPTION, tmp_path) == (
        "firewall-config:etc/nftables.conf",)


def _nft(tmp_path, tables, table_json, status=0, json_status=0):
    script = tmp_path / "tools" / "nft"
    script.parent.mkdir(exist_ok=True)
    script.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "-j" ]; then\n'
        f"cat <<'EOF'\n{table_json}\nEOF\nexit {json_status}\nfi\n"
        f"cat <<'EOF'\n{tables}EOF\nexit {status}\n")
    script.chmod(0o755)
    return (str(script),)


def _systemctl(tmp_path):
    from test_retired_residue import _show, _tool
    return _tool(tmp_path, "systemctl", _show())


@pytest.mark.parametrize("table_json, json_status, expected", [
    (OWN_TABLE, 0, ()),
    (OLD_TABLE, 0, ("nft:table inet azazel_decoy",)),
    (OWN_TABLE.replace(contract.NFT_TABLE_COMMENT, "operator"), 0,
     ("nft:table inet azazel_decoy",)),
    ("", 1, ("nft:unverifiable",)),
], ids=["ours", "removed-design", "someone-elses", "unlistable"])
def test_the_installer_accepts_only_this_products_live_table(tmp_path, table_json, json_status,
                                                             expected):
    host = tmp_path / "host"
    host.mkdir()
    tools = LiveTools(systemctl=_systemctl(tmp_path),
                      nft=_nft(tmp_path, "table inet filter\ntable inet azazel_decoy\n",
                               table_json, json_status=json_status))
    assert retired_residue_live.residue(host, live=tools) == expected


def test_the_live_tool_still_runs_with_the_standard_library_only(tmp_path):
    result = subprocess.run([sys.executable, "-IS", str(REPO / "tools/retired_residue_live.py"),
                             str(tmp_path)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and result.stdout == ""


def test_the_contract_module_uses_the_standard_library_only():
    tree = ast.parse((REPO / "runtime/src/azazel_nexus_runtime/decoy_contract.py").read_text())
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                for alias in node.names}
    imported |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert imported <= {"json", "__future__"}


class _BootClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def test_a_default_route_that_arrives_late_at_boot_is_waited_for(tmp_path):
    route = tmp_path / "route"
    route.write_text(ROUTE.splitlines()[0] + "\n")
    clock = _BootClock()

    def sleep(seconds):
        clock.sleep(seconds)
        if clock.now >= 4.0:
            route.write_text(ROUTE)

    host = FakeHost()
    (tmp_path / "rt").mkdir()
    events = []
    code = decoy_shape.main([], run=host, route_file=route, wan_file=tmp_path / "rt" / "wan.json",
                            ready=lambda: events.append("ready"),
                            wait=lambda: events.append("wait"), clock=clock, sleep=sleep)
    assert code == 0 and events == ["ready", "wait"]
    assert clock.now == 4.0
    assert json.loads((tmp_path / "rt" / "wan.json").read_text())["interface"] == "wan0"


def test_no_default_route_is_refused_after_the_bounded_wait(tmp_path, capsys):
    route = tmp_path / "route"
    route.write_text(ROUTE.splitlines()[0] + "\n")
    clock = _BootClock()
    host = FakeHost()
    (tmp_path / "rt").mkdir()
    code = decoy_shape.main([], run=host, route_file=route, wan_file=tmp_path / "rt" / "wan.json",
                            ready=lambda: pytest.fail("ready"), wait=lambda: None,
                            clock=clock, sleep=clock.sleep)
    assert code == 1
    assert "refused: no_default_route" in capsys.readouterr().err
    assert clock.now == decoy_shape.DISCOVER_DEADLINE < 30
    assert host.calls == []


def test_a_refusal_that_is_not_about_a_late_uplink_is_not_retried(tmp_path):
    route = tmp_path / "route"
    route.write_text(ROUTE.replace("wan0", "bad;name"))
    clock = _BootClock()
    with pytest.raises(decoy_shape.ShapeRefused, match="interface_name_refused"):
        decoy_shape.discover_waiting(FakeHost(), route, clock=clock, sleep=clock.sleep)
    assert clock.sleeps == []
