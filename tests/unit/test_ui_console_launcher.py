"""The console launcher (ADR-0028 D7): a logged-in console with one press.

`azazel-nexus ui-login --raw` gives the code alone through the same reader and
checks as `ui-login`; `packaging/console/azazel-nexus-console` passes it to the
browser only inside a private redirect page, in the URL fragment; the page
(`app.js`) removes the fragment before its first request and posts the code as
its login form would. Nothing here starts a real browser or a real UI.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from azazel_nexus import ui_login, ui_wake
from azazel_nexus.cli import main

REPO = Path(__file__).resolve().parents[2]
LAUNCHER = REPO / "packaging" / "console" / "azazel-nexus-console"
DESKTOP = REPO / "packaging" / "console" / "azazel-nexus-console.desktop"
STATIC = REPO / "runtime" / "src" / "azazel_nexus_runtime" / "ui_static"
CODE = "ABCDEFGHJK"


def _record(code=CODE, issued_at=None, port=8443) -> bytes:
    issued = time.time() if issued_at is None else issued_at
    return json.dumps({"schema": ui_login.SCHEMA, "code": code, "issued_at": issued,
                       "expires_at": issued + ui_login.CODE_TTL_S,
                       "url": f"http://127.0.0.1:{port}/"}).encode()


def _publish(root: Path, raw: bytes) -> Path:
    path = ui_login.login_code_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


# -- `ui-login --raw` -------------------------------------------------------------


def _raw(monkeypatch, root, now):
    from azazel_nexus import cli

    monkeypatch.setenv("AZAZEL_ROOT", str(root))
    monkeypatch.setattr(cli, "_now", lambda: now)
    monkeypatch.setattr(ui_wake, "wake_ui", lambda port: False)
    out, err = io.StringIO(), io.StringIO()
    return main(["ui-login", "--raw"], out=out, err=err), out.getvalue(), err.getvalue()


def test_raw_prints_the_code_alone(tmp_path, monkeypatch):
    _publish(tmp_path, _record(issued_at=1_800_000_000.0))
    code, out, err = _raw(monkeypatch, tmp_path, "2027-01-15T08:00:20Z")
    assert (code, out, err) == (0, CODE + "\n", "")


def test_raw_refuses_on_stderr_with_the_same_checks(tmp_path, monkeypatch):
    code, out, err = _raw(monkeypatch, tmp_path, "2027-01-15T08:00:00Z")
    assert code == 1 and out == "" and "no login code is readable" in err
    _publish(tmp_path, _record(issued_at=1_800_000_000.0))
    code, out, err = _raw(monkeypatch, tmp_path, "2027-01-15T08:01:00Z")
    assert code == 1 and out == "" and "nothing listens on" in err and CODE not in err
    code, out, err = _raw(monkeypatch, tmp_path, "2027-01-15T07:59:00Z")
    assert code == 1 and out == "" and "future" in err and CODE not in err


def test_ui_login_and_raw_share_one_reading():
    import inspect

    source = inspect.getsource(ui_login.run)
    assert "current_code(" in source and "read_snapshot" not in source


# -- the launcher -------------------------------------------------------------------

pytestmark_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="bash is not installed")


def _fake_cli(tmp_path: Path) -> Path:
    """`azazel-nexus` as the launcher finds it: this checkout's real CLI."""
    path = tmp_path / "bin" / "azazel-nexus"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "#!/bin/sh\n"
        f"PYTHONPATH={REPO / 'src'} exec {sys.executable} -c "
        "'import sys; from azazel_nexus.cli import main; sys.exit(main(sys.argv[1:]))' \"$@\"\n")
    path.chmod(0o755)
    return path


def _fake_browser(tmp_path: Path) -> tuple[Path, Path]:
    """Records its arguments and, for a file: URL, the page and its modes."""
    record = tmp_path / "browser.json"
    path = tmp_path / "bin" / "fake-browser"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"#!{sys.executable}\n"
        "import json, os, stat, sys\n"
        "seen = {'argv': sys.argv[1:]}\n"
        "target = sys.argv[-1]\n"
        "if target.startswith('file://'):\n"
        "    page = target[len('file://'):]\n"
        "    seen['page'] = open(page, encoding='utf-8').read()\n"
        "    seen['file_mode'] = stat.S_IMODE(os.stat(page).st_mode)\n"
        "    seen['dir_mode'] = stat.S_IMODE(os.stat(os.path.dirname(page)).st_mode)\n"
        "    seen['dir'] = os.path.dirname(page)\n"
        f"open({str(record)!r}, 'w').write(json.dumps(seen))\n")
    path.chmod(0o755)
    return path, record


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _launch(tmp_path, root, *args, port=None):
    runtime_dir = tmp_path / "xdg"
    runtime_dir.mkdir(mode=0o700, exist_ok=True)
    browser, record = _fake_browser(tmp_path)
    env = {"PATH": "/usr/bin:/bin", "AZAZEL_ROOT": str(root),
           "AZAZEL_NEXUS_CLI": str(_fake_cli(tmp_path)),
           "AZAZEL_CONSOLE_BROWSER": str(browser), "XDG_RUNTIME_DIR": str(runtime_dir),
           "AZAZEL_UI_PORT": str(port or _free_port()), "AZAZEL_CONSOLE_HOLD_S": "1"}
    done = subprocess.run(["bash", str(LAUNCHER), *args], env=env, capture_output=True,
                          text=True, timeout=60)
    deadline = time.time() + 10
    while not record.exists() and time.time() < deadline:
        time.sleep(0.05)
    seen = json.loads(record.read_text()) if record.exists() else None
    return done, seen, runtime_dir


@pytestmark_bash
def test_the_launcher_opens_a_private_redirect_with_the_code_in_the_fragment_only(tmp_path):
    root = tmp_path / "root"
    _publish(root, _record())
    done, seen, runtime_dir = _launch(tmp_path, root)
    assert done.returncode == 0, done.stderr
    # Never on the launcher's output, never in any process's arguments.
    assert CODE not in done.stdout + done.stderr
    assert len(seen["argv"]) == 1 and seen["argv"][0].startswith("file://")
    assert CODE not in " ".join(seen["argv"])
    # Only in the private page, after `#`, with no query string.
    assert seen["page"].count(CODE) == 2
    for part in seen["page"].split('"'):
        if CODE in part:
            url = part.split("url=", 1)[-1]
            assert url.startswith("http://127.0.0.1:") and "?" not in url
            assert url.split("#", 1)[1] == f"login={CODE}"
    assert seen["dir_mode"] == 0o700 and seen["file_mode"] == 0o600
    assert Path(seen["dir"]).parent == runtime_dir
    # Removed once held; nothing else left behind.
    assert not Path(seen["dir"]).exists() and list(runtime_dir.iterdir()) == []


@pytestmark_bash
def test_kiosk_passes_only_the_flag_and_the_file(tmp_path):
    root = tmp_path / "root"
    _publish(root, _record())
    done, seen, _ = _launch(tmp_path, root, "--kiosk")
    assert done.returncode == 0
    assert seen["argv"][0] == "--kiosk" and seen["argv"][1].startswith("file://")
    assert len(seen["argv"]) == 2


@pytestmark_bash
def test_without_a_code_it_opens_the_plain_login_page(tmp_path):
    port = _free_port()
    done, seen, runtime_dir = _launch(tmp_path, tmp_path / "root", port=port)
    assert done.returncode == 1
    assert seen["argv"] == [f"http://127.0.0.1:{port}/"]
    assert "no login code is readable" in done.stderr and "opened the login page" in done.stderr
    assert "sudo systemctl enable --now azazel-ui.socket" in done.stderr
    assert list(runtime_dir.iterdir()) == []


@pytestmark_bash
def test_an_expired_code_is_not_passed_on(tmp_path):
    root = tmp_path / "root"
    _publish(root, _record(issued_at=time.time() - 120))
    done, seen, _ = _launch(tmp_path, root)
    assert done.returncode == 1 and CODE not in json.dumps(seen) + done.stderr


@pytestmark_bash
def test_a_ui_not_yet_started_is_started_by_one_connection(tmp_path):
    """Socket activation: the first connection starts the UI, which publishes a code."""
    root = tmp_path / "root"
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    received = []

    def activate():
        conn, _ = listener.accept()
        conn.settimeout(2)
        try:
            received.append(conn.recv(64))
        except OSError:
            received.append(b"")
        conn.close()
        _publish(root, _record(port=port))

    thread = threading.Thread(target=activate, daemon=True)
    thread.start()
    try:
        done, seen, _ = _launch(tmp_path, root, port=port)
    finally:
        listener.close()
    assert done.returncode == 0, done.stderr
    assert received == [b""], "ui-login sends nothing on the activating connection"
    assert CODE not in done.stdout + done.stderr
    assert seen["argv"][0].startswith("file://") and f"#login={CODE}" in seen["page"]


@pytestmark_bash
def test_the_launcher_refuses_an_unknown_option(tmp_path):
    done = subprocess.run(["bash", str(LAUNCHER), "--url", "x"], capture_output=True,
                          text=True, timeout=30)
    assert done.returncode == 2


def test_the_launcher_names_no_code_in_an_argument_or_a_query():
    script = LAUNCHER.read_text(encoding="utf-8")
    assert "?login" not in script and "?code" not in script
    assert '#login=${code}' in script
    # The browser is only ever given the redirect file or the plain page.
    assert script.count('open_page "') == 3
    assert set(line.strip() for line in script.splitlines() if line.strip().startswith('open_page "')) == {
        'open_page "$page"', 'open_page "file://${redirect}"'}
    assert "umask 077" in script and "mktemp -d" in script
    assert os.access(LAUNCHER, os.X_OK)


def test_the_desktop_entry_runs_the_installed_launcher_and_is_not_installed_for_anyone():
    entry = DESKTOP.read_text(encoding="utf-8")
    assert "Exec=/usr/share/azazel/console/azazel-nexus-console\n" in entry
    assert "Terminal=false" in entry
    installer = (REPO / "packaging" / "install.sh").read_text(encoding="utf-8")
    assert ('"$HERE"/console/azazel-nexus-console "${DESTDIR:-}/usr/share/azazel/console/'
            'azazel-nexus-console"') in installer
    commands = "\n".join(line for line in installer.splitlines()
                         if not line.lstrip().startswith("#"))
    for place in ("/etc/xdg/autostart", "/usr/share/applications", "/.config/autostart"):
        assert place not in commands


# -- the page -------------------------------------------------------------------------


def _page(hash_value, session="unauth", login="200"):
    out = subprocess.run(
        ["node", str(Path(__file__).with_name("ui_launch_harness.js")), str(STATIC / "app.js"),
         str(STATIC / "labels.json"), hash_value, session, login],
        capture_output=True, text=True, timeout=60, check=True)
    result = json.loads(out.stdout.strip().splitlines()[-1])
    assert "harness_error" not in result, result
    return result


needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


@needs_node
def test_the_page_clears_the_fragment_before_any_request_then_logs_in():
    result = _page(f"#login={CODE}")
    events = result["events"]
    assert events[0] == {"replace": "/", "hash_before": f"#login={CODE}"}
    requests = [e for e in events if "fetch" in e]
    assert requests and all(e["hash_at_request"] == "" for e in requests)
    logins = [e for e in requests if e["fetch"] == "/api/login"]
    assert len(logins) == 1 and json.loads(logins[0]["body"]) == {"code": CODE}
    assert [e["fetch"] for e in requests[:3]] == ["/static/labels.json", "/api/session", "/api/login"]
    assert result["login_hidden"] is True and result["logout_hidden"] is False


@needs_node
def test_a_refused_launch_code_falls_back_to_the_login_form_with_the_usual_message():
    result = _page(f"#login={CODE}", login="403")
    assert result["login_hidden"] is False and result["code_field"] == ""
    assert result["login_msg"].startswith("コードが違うか、使用済み・期限切れです。")
    assert result["hash_after"] == ""


@needs_node
@pytest.mark.parametrize("value", ["#login=", "#login=AB<CD", "#login=" + "A" * 40, "#login=A&x=1"])
def test_a_malformed_login_fragment_is_removed_and_not_sent(value):
    result = _page(value)
    assert result["events"][0]["replace"] == "/" and result["hash_after"] == ""
    assert not [e for e in result["events"] if e.get("fetch") == "/api/login"]
    assert result["login_hidden"] is False


@needs_node
def test_an_open_session_ignores_the_launch_code():
    result = _page(f"#login={CODE}", session="authenticated")
    assert not [e for e in result["events"] if e.get("fetch") == "/api/login"]
    assert result["hash_after"] == "" and result["login_hidden"] is True


@needs_node
@pytest.mark.parametrize("value", ["-", "#soc"])
def test_without_a_login_fragment_nothing_changes(value):
    result = _page(value)
    assert not [e for e in result["events"] if "replace" in e and e["hash_before"].startswith("#login")]
    assert not [e for e in result["events"] if e.get("fetch") == "/api/login"]
    assert result["login_hidden"] is False


def test_the_desktop_icon_is_the_pages_brand_mark():
    """Shipped beside the launcher so the installer needs nothing outside packaging/."""
    icon = REPO / "packaging" / "console" / "azazel-nexus-console.png"
    assert icon.read_bytes() == (STATIC / "mark.png").read_bytes()
