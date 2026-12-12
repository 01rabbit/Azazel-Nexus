"""Field console dashboard (prototype, tools/field_console): the Field COP's field view.

Resources are read from a fake /proc and /sys under a temporary root; the
helper is run against a saved read model with this interpreter and the
repository's source; the HTTP checks use a stub dashboard, so nothing reads
or touches the host.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CONSOLE = REPO / "tools" / "field_console"
FIXTURE = REPO / "tests" / "fixtures" / "ui" / "demo-status-view.json"
if str(CONSOLE) not in sys.path:
    sys.path.insert(0, str(CONSOLE))


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, CONSOLE / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


dashboard = _load("field_console_dashboard", "dashboard.py")


# -- host resources ------------------------------------------------------------------


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _fake_host(root: Path, *, capacity="42", temp="56000", high="80000", crit="100000") -> Path:
    for resource in ("cpu", "memory", "io"):
        _write(root / "proc" / "pressure" / resource,
               "some avg10=0.00 avg60=12.50 avg300=0.00 total=100\n"
               "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    _write(root / "proc" / "meminfo",
           "MemTotal:       8000000 kB\nMemAvailable:   2000000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
    _write(root / "proc" / "loadavg", "0.10 0.20 0.30 1/100 1\n")
    bat = root / "sys" / "class" / "power_supply" / "BAT0"
    _write(bat / "type", "Battery\n")
    _write(bat / "capacity", capacity + "\n")
    _write(bat / "status", "Discharging\n")
    _write(bat / "serial_number", "must-not-be-read\n")
    ac = root / "sys" / "class" / "power_supply" / "AC"
    _write(ac / "type", "Mains\n")
    _write(ac / "online", "0\n")
    zone = root / "sys" / "class" / "thermal" / "thermal_zone0"
    _write(zone / "type", "x86_pkg_temp\n")
    _write(zone / "temp", temp + "\n")
    hwmon = root / "sys" / "class" / "hwmon" / "hwmon0"
    _write(hwmon / "name", "coretemp\n")
    _write(hwmon / "temp1_label", "Package id 0\n")
    _write(hwmon / "temp1_max", high + "\n")
    _write(hwmon / "temp1_crit", crit + "\n")
    return root


def test_resources_read_from_a_fake_host(tmp_path):
    section = dashboard.resources_section(_fake_host(tmp_path), now=1000.0)
    assert section["status"] == "measured" and section["reason_code"] is None
    assert section["source"] == {"kind": "host_files_at_read", "reader": "field_console",
                                 "observed_at": 1000.0,
                                 "not_read": list(dashboard.RESOURCES_NOT_READ)}
    battery = section["power"]["batteries"][0]
    assert battery["capacity_percent"] == 42 and battery["charge_state"] == "Discharging"
    assert "must-not-be-read" not in json.dumps(section)
    assert section["power"]["mains"][0]["online"] is False
    assert section["thermal"]["package_celsius"] == [56.0]
    # The CPU's own limits (#535's reader): what the dashboard colours the temperature by.
    assert section["thermal"]["high_celsius"] == 80.0
    assert section["thermal"]["crit_celsius"] == 100.0
    assert section["memory"]["total_bytes"] == 8000000 * 1024
    assert section["memory"]["available_bytes"] == 2000000 * 1024
    assert section["pressure"]["cpu"]["some"]["avg60"] == 12.5


def test_missing_host_files_are_unknown_never_zero(tmp_path):
    section = dashboard.resources_section(tmp_path, now=1.0)
    assert section["status"] == "unknown"
    assert section["reason_code"] == "no_resource_measured"
    for name in ("memory", "power", "thermal", "throttle", "load"):
        assert section[name]["status"] == "unknown", name
        assert section[name]["reason_code"] == "absent", name
    assert section["power"].get("batteries") in (None, [])
    assert section["thermal"]["package_celsius"] == []
    assert section["thermal"]["high_celsius"] is None and section["thermal"]["crit_celsius"] is None


def test_unparsable_battery_is_not_a_number(tmp_path):
    section = dashboard.resources_section(_fake_host(tmp_path, capacity="lots"), now=1.0)
    battery = section["power"]["batteries"][0]
    assert battery["capacity_percent"] is None


# -- the document ------------------------------------------------------------------------


def _helper(*args, stdin: dict) -> dict:
    done = subprocess.run([sys.executable, "-I", str(CONSOLE / "nexus_view.py"),
                           "--path", str(REPO / "src"), *args],
                          input=json.dumps(stdin).encode(), capture_output=True, timeout=120,
                          check=True)
    return json.loads(done.stdout)


def test_helper_projects_a_saved_read_model_with_the_console_resources(tmp_path):
    resources = dashboard.resources_section(_fake_host(tmp_path), now=5.0)
    model = _helper("--fixture", str(FIXTURE),
                    stdin={"served_at": "2026-12-10T00:00:00Z", "resources": resources})
    assert model["schema"] == "azazel-nexus/ui-model/1"
    assert model["origin"]["kind"] == "fixture"
    assert model["read_model"]["status"] == "read"
    assert model["sections"]["resources"] == resources
    # The fixed statement of who decides is the read model's, unchanged.
    assert model["authority"]["decision_and_enforcement"] == "edge"
    assert model["summary"]["next"]["items"]


def test_helper_keeps_a_saved_read_model_resources_when_none_is_given():
    model = _helper("--fixture", str(FIXTURE), stdin={"served_at": None, "resources": None})
    saved = json.loads(FIXTURE.read_text())["sections"]["resources"]
    assert model["sections"]["resources"] == saved


class Runner:
    def __init__(self, rc=0, out=b""):
        self.rc, self.out, self.calls = rc, out, []

    def __call__(self, argv, stdin, timeout):
        self.calls.append((list(argv), json.loads(stdin)))
        return self.rc, self.out


def _doc(**extra) -> bytes:
    return json.dumps({"schema": "azazel-nexus/ui-model/1", **extra}).encode()


def test_live_reads_send_the_console_resources_to_the_helper(tmp_path):
    run = Runner(out=_doc())
    dash = dashboard.Dashboard(python="/venv/python", resources_root=_fake_host(tmp_path),
                               run=run, clock=lambda: 100.0)
    assert dash.document() == (200, _doc())
    argv, stdin = run.calls[0]
    assert argv[:3] == ["/venv/python", "-I", str(CONSOLE / "nexus_view.py")]
    assert "--fixture" not in argv
    assert stdin["served_at"] == "1970-01-01T00:01:40Z"
    assert stdin["resources"]["power"]["batteries"][0]["capacity_percent"] == 42


def test_a_saved_read_model_keeps_its_own_resources():
    run = Runner(out=_doc())
    dashboard.Dashboard(fixture=FIXTURE, run=run).document()
    argv, stdin = run.calls[0]
    assert argv[-2:] == ["--fixture", str(FIXTURE)]
    assert stdin["resources"] is None


@pytest.mark.parametrize("rc,out,code", [
    (-1, b"", "helper_unavailable"),
    (-2, b"", "helper_timeout"),
    (1, b"", "helper_failed"),
    (0, b"not json", "document_invalid"),
    (0, b"[]", "document_invalid"),
    (0, json.dumps({"schema": "azazel-nexus/status-view/4"}).encode(), "document_invalid"),
])
def test_failures_are_fixed_words_never_the_helper_output(tmp_path, rc, out, code):
    dash = dashboard.Dashboard(resources_root=tmp_path, run=Runner(rc, out))
    status, body = dash.document()
    assert status == 503
    value = json.loads(body)
    assert value == {"error": dashboard.FAILURES[code], "code": code}


def test_reads_are_cached_briefly(tmp_path):
    now = [100.0]
    run = Runner(out=_doc())
    dash = dashboard.Dashboard(resources_root=tmp_path, run=run, clock=lambda: now[0])
    dash.document()
    now[0] += dashboard.CACHE_S - 0.5
    dash.document()
    assert len(run.calls) == 1
    now[0] += 1.0
    dash.document()
    assert len(run.calls) == 2


# -- HTTP ----------------------------------------------------------------------------------


class StubDash:
    def document(self):
        return 200, _doc(origin={"kind": "fixture"})


@pytest.fixture()
def served():
    server_mod = _load("field_console_server", "server.py")
    server_mod.Handler.dash = StubDash()
    httpd = server_mod.ThreadingHTTPServer(("127.0.0.1", 0), server_mod.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def _get(port, path, host, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest(method, path, skip_host=True)
    conn.putheader("Host", host)
    conn.endheaders()
    response = conn.getresponse()
    body = response.read()
    conn.close()
    return response, body


def test_dashboard_endpoint_answers_only_the_console_host(served):
    response, body = _get(served, "/api/dashboard", "127.0.0.1:8450")
    assert response.status == 200
    assert json.loads(body)["schema"] == "azazel-nexus/ui-model/1"
    assert response.getheader("Content-Security-Policy").startswith("default-src 'self'")
    assert response.getheader("Cache-Control") == "no-store"
    assert _get(served, "/api/dashboard", "localhost:8450")[0].status == 200
    for host in ("evil.example:8450", "127.0.0.1", f"127.0.0.1:{served}", "localhost:80", ""):
        response, body = _get(served, "/api/dashboard", host)
        assert response.status == 421, host
        assert b"schema" not in body


def test_dashboard_endpoint_is_read_only(served):
    conn = http.client.HTTPConnection("127.0.0.1", served, timeout=10)
    conn.request("POST", "/api/dashboard", body=b"{}",
                 headers={"Host": "127.0.0.1:8450", "Content-Type": "application/json"})
    assert conn.getresponse().status == 404
    conn.close()


@pytest.mark.parametrize("name,kind", [("cop.js", "text/javascript"), ("cop.css", "text/css"),
                                       ("labels.json", "application/json"), ("app.js", "text/javascript")])
def test_static_files_are_served(served, name, kind):
    response, body = _get(served, f"/static/{name}", "127.0.0.1:8450")
    assert response.status == 200 and response.getheader("Content-Type").startswith(kind)
    assert body == (CONSOLE / "static" / name).read_bytes()


def test_page_has_the_field_cop_screens_dashboard_first_and_the_authority_line(served):
    response, body = _get(served, "/", "127.0.0.1:8450")
    page = body.decode()
    order = ["dashboard", "soc", "noc", "loop", "sustainment", "recovery", "net"]
    tabs = [page.index(f'id="tab-{name}"') for name in order]
    assert tabs == sorted(tabs)
    for name in order:
        assert f'id="panel-{name}"' in page
    assert 'id="tab-dashboard" aria-controls="panel-dashboard" aria-selected="true"' in page
    assert 'class="view-field mode-day"' in page  # 現場 and 昼 are the defaults
    assert 'id="mode-night"' in page and 'id="view-analyst"' in page
    assert "判断と遮断は Edge だけが行います" in page
    assert "__CSRF_TOKEN__" not in page


def test_visible_words_are_japanese():
    page = (CONSOLE / "static" / "index.html").read_text()
    for word in (">DAY<", ">NIGHT<", "INTEGRATED", "SUSTAINMENT", "RECOVERY"):
        assert word not in page, word
    cop = (CONSOLE / "static" / "cop.js").read_text()
    for word in ("NOT MEASURED", "MODEL NOT PROVIDED", "ROLE UNKNOWN", "LAB HOST"):
        assert word not in cop, word
    state = (CONSOLE / "console_state.py").read_text()
    for word in ("UPSTREAM", "INTAKE", "EXPLAIN", '"AUDIT"'):
        assert word not in state, word


# -- the page's colour rules (run with node) ----------------------------------------------


NODE = shutil.which("node")


def _cop(expr: str):
    script = ("const cop = require(process.argv[1]);"
              "const labels = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));"
              f"process.stdout.write(JSON.stringify({expr}));")
    done = subprocess.run([NODE, "-e", script, str(CONSOLE / "static" / "cop.js"),
                           str(CONSOLE / "static" / "labels.json")],
                          capture_output=True, text=True, timeout=30, check=True)
    return json.loads(done.stdout)


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_thresholds_30_and_60():
    tones = _cop("[0, 29.9, 30, 59.9, 60, 100, null, '60', NaN].map(function (v) { return cop.levelTone(v); })")
    assert tones == ["bad", "bad", "warn", "warn", "ok", "ok",
                     "unknown", "unknown", "unknown"]  # null, a string and NaN are not measurements


def _model(resources=None, storage=None):
    sections = {}
    if resources is not None:
        sections["resources"] = resources
    if storage is not None:
        sections["storage"] = storage
    return {"sections": sections}


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_nothing_read_is_grey_never_green():
    model = json.dumps(_model())
    levels = _cop(f"cop.resourceLevels({model})")
    assert {l["tone"] for l in levels} == {"unknown"}
    assert {l["text"] for l in levels} == {"未取得"}
    assert _cop(f"cop.areaTone({model}, labels, 'resource', 'not_collected')") == "unknown"


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_resource_levels_from_a_fake_host(tmp_path):
    resources = dashboard.resources_section(_fake_host(tmp_path), now=1.0)
    storage = {"locations": [{"label": "state_root", "total_bytes": 100, "available_bytes": 65}]}
    levels = {l["key"]: l for l in _cop(f"cop.resourceLevels({json.dumps(_model(resources, storage))})")}
    assert (levels["battery"]["pct"], levels["battery"]["tone"]) == (42, "warn")
    assert levels["memory"]["tone"] == "bad"       # 25% left
    assert levels["storage"]["tone"] == "ok"       # 65% left
    assert levels["psi-cpu"]["tone"] == "ok"       # 87.5% room
    assert levels["temp"]["tone"] == "ok"          # 56 °C, below the CPU's own 80 °C
    assert levels["temp"]["text"] == "56 ℃（上限 100 ℃）"
    tone = _cop(f"cop.areaTone({json.dumps(_model(resources, storage))}, labels, 'resource', 'measured')")
    assert tone == "bad"                           # the worst value read decides


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@pytest.mark.parametrize("temp,high,crit,tone", [
    ("85000", "80000", "100000", "warn"),
    ("100000", "80000", "100000", "bad"),
    ("50000", "80000", "100000", "ok"),
])
def test_temperature_uses_the_cpu_limits(tmp_path, temp, high, crit, tone):
    resources = dashboard.resources_section(_fake_host(tmp_path, temp=temp, high=high, crit=crit), now=1.0)
    levels = {l["key"]: l for l in _cop(f"cop.resourceLevels({json.dumps(_model(resources))})")}
    assert levels["temp"]["tone"] == tone


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_temperature_without_limits_or_throttle_is_grey(tmp_path):
    root = _fake_host(tmp_path)
    shutil.rmtree(root / "sys" / "class" / "hwmon")
    resources = dashboard.resources_section(root, now=1.0)
    assert resources["throttle"]["status"] == "unknown"
    levels = {l["key"]: l for l in _cop(f"cop.resourceLevels({json.dumps(_model(resources))})")}
    assert levels["temp"]["tone"] == "unknown"


# -- what was copied -----------------------------------------------------------------------


def test_vocabulary_is_the_field_cop_labels():
    runtime = REPO / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static" / "labels.json"
    assert (CONSOLE / "static" / "labels.json").read_bytes() == runtime.read_bytes()


@pytest.mark.parametrize("name", ["cop.js", "app.js"])
def test_scripts_write_text_only(name):
    source = (CONSOLE / "static" / name).read_text()
    for sink in (".innerHTML", ".outerHTML", "insertAdjacentHTML(", "document.write(", "eval(", "Function("):
        assert sink not in source, sink


def test_install_copies_every_console_file():
    script = (CONSOLE / "install.sh").read_text()
    for path in sorted(CONSOLE.glob("*.py")) + sorted((CONSOLE / "static").iterdir()):
        assert f" {path.name}" in script, path.name


# -- units: the loop's audit writer and helpers that are idle by design -----------------


def _unit(name, load="loaded", active="inactive", status="read"):
    if status != "read":
        return {"unit": name, "status": "unknown", "load_state": None, "active_state": None,
                "sub_state": None, "reason_code": "bus_unavailable"}
    return {"unit": name, "status": "read", "load_state": load, "active_state": active,
            "sub_state": "dead", "reason_code": None}


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_audit_box_shows_the_loop_writer_and_helpers_stay_neutral():
    cop = (CONSOLE / "static" / "cop.js").read_text()
    assert '["監査", ["azazel-auditd-loop.service"], "recovery"]' in cop
    units = [_unit("azazel-auditd.service"), _unit("azazel-auditd-loop.service", active="active"),
             _unit("azazel-auditd-loop.service"), _unit("azazel-mio-referenced.service", load="not-found"),
             _unit("azazel-commissiond.service", active="failed"), _unit("azazel-edge-core.service", status="unknown"),
             _unit("azazel-units-observe.service")]
    looks = _cop(f"{json.dumps(units)}.map(function (u) {{ return cop.unitLook(u); }})")
    assert looks[0] == ["u-none", "–", "待機（起動時の補助）"]      # the bootstrap helper is not a failure
    assert looks[1] == ["u-active", "●", "稼働"]
    assert looks[2] == ["u-idle", "○", "停止"]                      # the loop writer stopped is shown as stopped
    assert looks[3] == ["u-none", "–", "この構成に無い"]
    assert looks[4] == ["u-failed", "■", "失敗"]                    # a helper's failure is still a failure
    assert looks[5] == ["u-none", "？", "不明"]                      # unknown is never green
    assert looks[6][2].startswith("待機")
    counted = _cop(f"cop.countedUnits({json.dumps(units)}).map(function (u) {{ return u.unit; }})")
    assert counted == ["azazel-auditd-loop.service", "azazel-auditd-loop.service",
                       "azazel-commissiond.service", "azazel-edge-core.service"]
    # Nothing on this node pulled it in: neutral and not counted.
    idle = [_unit("azazel-watchdog.service", load="not-loaded")]
    assert _cop(f"cop.unitLook({json.dumps(idle[0])})")[0] == "u-none"
    assert _cop(f"cop.countedUnits({json.dumps(idle)}).length") == 0
