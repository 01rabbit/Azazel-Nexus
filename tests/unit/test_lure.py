"""The lure prototype: records attempts, never stores a password, keeps its caps."""

import asyncio
import base64
import importlib.util
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("lure", ROOT / "tools" / "lure" / "lure.py")
lure = importlib.util.module_from_spec(SPEC)
sys.modules["lure"] = lure
SPEC.loader.exec_module(lure)


def run(events, scenario, **options):
    async def go():
        server = lure.Lure("127.0.0.1", 0, 0, events, **options)
        ports = await server.start()
        try:
            return await scenario(*ports)
        finally:
            await asyncio.sleep(0.05)
            await server.close()
    return asyncio.run(go())


def rows(events):
    return [json.loads(line) for line in Path(events).read_text().splitlines()]


async def telnet(port, user, password):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    seen = await reader.readuntil(b"login: ")
    writer.write(user + b"\r\n")
    seen += await reader.readuntil(b"Password: ")
    writer.write(password + b"\r\n")
    seen += await reader.read()
    writer.close()
    return seen


async def http(port, request):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    try:
        reply = await reader.read()
    except ConnectionResetError:
        reply = b""
    writer.close()
    return reply


def test_telnet_login_is_refused_and_only_the_password_length_is_kept(tmp_path):
    events = tmp_path / "events.jsonl"
    seen = run(events, lambda t, h: telnet(t, b"root", b"hunter2-secret"))
    assert seen.startswith(b"\r\nlogin: ") and seen.endswith(b"Login incorrect\r\n")
    [row] = rows(events)
    assert row["schema"] == "azazel-lure/event/v1" and row["service"] == "telnet"
    assert row["username"] == "root" and row["password_len"] == len(b"hunter2-secret")
    assert row["outcome"] == "closed" and row["src"] == "127.0.0.1" and row["http"] is None
    assert row["at"].endswith("Z") and row["bytes_in"] > 0
    assert "hunter2" not in events.read_text()
    assert oct(events.stat().st_mode & 0o777) == oct(0o640)


def test_control_bytes_and_telnet_negotiation_are_escaped(tmp_path):
    events = tmp_path / "events.jsonl"
    run(events, lambda t, h: telnet(t, b"\xff\xfb\x01ad\x1b[31mmin\\\xe3\x81\x82", b"x"))
    [row] = rows(events)
    assert row["username"] == "ad\\x1b[31mmin\\\\\\xe3\\x81\\x82"
    assert all(0x20 <= ord(c) < 0x7F for c in row["username"])


def test_http_get_serves_the_page_and_post_is_refused_without_keeping_the_password(tmp_path):
    events = tmp_path / "events.jsonl"

    async def both(t, h):
        page = await http(h, b"GET /admin HTTP/1.1\r\nHost: x\r\nUser-Agent: scan\x01er\r\n\r\n")
        body = b"username=admin&password=topsecret"
        post = await http(h, b"POST /login HTTP/1.1\r\nContent-Length: " + str(len(body)).encode()
                          + b"\r\n\r\n" + body)
        token = base64.b64encode(b"guest:pw12345")
        basic = await http(h, b"GET / HTTP/1.1\r\nAuthorization: Basic " + token + b"\r\n\r\n")
        return page, post, basic

    page, post, basic = run(events, both)
    assert page.startswith(b"HTTP/1.1 200") and b"Router Admin" in page
    assert post.startswith(b"HTTP/1.1 401")
    get_row, post_row, basic_row = rows(events)
    assert get_row["http"] == {"method": "GET", "path": "/admin", "user_agent": "scan\\x01er"}
    assert get_row["username"] is None and get_row["password_len"] is None
    assert post_row["username"] == "admin" and post_row["password_len"] == len("topsecret")
    assert basic_row["username"] == "guest" and basic_row["password_len"] == len("pw12345")
    text = events.read_text()
    assert "topsecret" not in text and "pw12345" not in text


def test_more_than_the_read_limit_is_recorded_as_oversize(tmp_path):
    events = tmp_path / "events.jsonl"
    run(events, lambda t, h: http(h, b"GET /" + b"A" * 6000 + b" HTTP/1.1\r\n\r\n"))
    [row] = rows(events)
    assert row["outcome"] == "oversize" and row["bytes_in"] > 4096


def test_a_silent_peer_times_out(tmp_path):
    events = tmp_path / "events.jsonl"

    async def idle(t, h):
        reader, writer = await asyncio.open_connection("127.0.0.1", h)
        await reader.read()
        writer.close()

    run(events, idle, connection_seconds=0.3)
    [row] = rows(events)
    assert row["outcome"] == "timeout"


def test_a_source_over_its_per_minute_budget_is_closed_and_recorded(tmp_path):
    events = tmp_path / "events.jsonl"

    async def many(t, h):
        return [await http(h, b"GET / HTTP/1.1\r\n\r\n") for _ in range(4)]

    replies = run(events, many, per_minute=2)
    assert [r.startswith(b"HTTP/1.1 200") for r in replies] == [True, True, False, False]
    assert [r["outcome"] for r in rows(events)] == ["closed", "closed", "rate_limited", "rate_limited"]


def test_the_file_rotates_and_keeps_one(tmp_path):
    events = tmp_path / "events.jsonl"
    recorder = lure.Recorder(events, rotate_bytes=400)
    for i in range(12):
        recorder.write({"schema": lure.EVENT_SCHEMA, "n": i, "pad": "x" * 60})
    rotated = events.with_name("events.jsonl.1")
    assert rotated.exists() and events.stat().st_size <= 400
    assert not events.with_name("events.jsonl.2").exists()
    numbers = [r["n"] for r in lure.read_events(events)]
    assert numbers == sorted(numbers) and numbers[-1] == 11


def test_summary_counts_windows_services_sources_and_latest(tmp_path):
    events = tmp_path / "events.jsonl"
    now = time.time()
    recorder = lure.Recorder(events)
    plan = [(now - 7200, "telnet", "172.16.0.10"), (now - 90000, "http", "172.16.0.11")]
    plan += [(now - 60, "http", "172.16.0.10")] * 3
    for at, service, src in plan:
        recorder.write({"schema": lure.EVENT_SCHEMA, "at": lure.utc(at), "service": service, "src": src})
    with open(events, "a") as stream:
        stream.write("not json\n")
    got = lure.summary(events, now)
    assert got["schema"] == "azazel-lure/summary/v1"
    assert (got["total"], got["last_24h"], got["last_hour"]) == (5, 4, 3)
    assert got["by_service"] == {"http": 4, "telnet": 1}
    assert got["top_sources"][0] == {"src": "172.16.0.10", "count": 4}
    assert len(got["latest"]) == 5 and got["latest"][0]["service"] == "http"
    assert lure.summary(tmp_path / "none.jsonl", now)["total"] == 0


def test_the_unit_is_unprivileged_and_confined_to_the_ap_side():
    unit = (ROOT / "tools" / "lure" / "azazel-lure.service").read_text()
    for line in ("DynamicUser=yes", "CapabilityBoundingSet=\n", "NoNewPrivileges=yes", "ProtectSystem=strict",
                 "IPAddressDeny=any", "IPAddressAllow=172.16.0.0/24", "RestrictAddressFamilies=AF_INET AF_INET6",
                 "StateDirectory=azazel/lure", "MemoryMax=64M"):
        assert line in unit
    assert "decoy" not in unit.lower() and "ExecStartPre" not in unit and "User=root" not in unit


def test_ssh_decoy_sends_a_banner_and_records_the_client_line(tmp_path):
    import asyncio as aio

    async def go():
        events = tmp_path / "events.jsonl"
        decoy = lure.Lure("127.0.0.1", 0, 0, events)
        await decoy.start((("127.0.0.1", 0, "ssh"),))
        port = decoy.servers[2].sockets[0].getsockname()[1]
        reader, writer = await aio.open_connection("127.0.0.1", port)
        banner = await reader.readline()
        writer.write(b"SSH-2.0-libssh_0.9.6\r\n")
        await writer.drain()
        await reader.read()
        writer.close()
        await aio.sleep(0.05)
        await decoy.close()
        return banner, [json.loads(line) for line in events.read_text().splitlines()]

    banner, rows = aio.run(go())
    assert banner.startswith(b"SSH-2.0-OpenSSH")
    assert rows[0]["service"] == "ssh" and rows[0]["ssh"] == {"client": "SSH-2.0-libssh_0.9.6"}
    assert "redirected_from_port" not in rows[0]


def test_decoy_spec_is_strict():
    import argparse
    import pytest
    _decoy_spec = lure._decoy_spec
    assert _decoy_spec("0.0.0.0:12222:ssh") == ("0.0.0.0", 12222, "ssh")
    for bad in ("0.0.0.0:12222", "0.0.0.0:x:ssh", "0.0.0.0:22:ftp"):
        with pytest.raises(argparse.ArgumentTypeError):
            _decoy_spec(bad)
