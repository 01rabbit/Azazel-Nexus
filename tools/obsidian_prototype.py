#!/usr/bin/env python3
"""Show the OBSIDIAN design prototype (#523 UI-01) on a saved read model.

    python3 tools/obsidian_prototype.py [--port 8601] [--scenario loop] --login-file DIR/login-code.json

The server is the shipped UI's own (`azazel_nexus_runtime.ui_serve`) in its
fixture mode: the same login, session, CSRF, Host check, headers and CSP, the
same `/api/view` projection (`ui_model.project`). Only the four static files
are taken from `prototypes/obsidian/` instead of the installed `ui_static/`.

Fixture only. There is no live mode: the prototype never reads a node, and
every screen carries the fixture banner. `--scenario loop` is the repository's
demo fixture (`tests/fixtures/ui/demo-status-view.json`); any other name is
one of the status read model's test scenarios (`tests/unit/test_status_view.py`
`SCENARIOS`), produced by running `status --json` in that scenario into a
temporary directory, so no state is hand-written.

It listens on 127.0.0.1 only, like `tools/ui_socket_activate.py`, and hands
the listener to the UI's server directly rather than through `adopt_listener`
(whose check uses `SO_ACCEPTCONN`, which macOS does not provide), so the
prototype can be reviewed on a developer's machine. This is a development
tool. It is not installed, no unit runs it, and it adds nothing to the runtime
package.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import socket
import sys
import tempfile
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PROTOTYPE = REPO / "prototypes" / "obsidian"
DEMO = REPO / "tests" / "fixtures" / "ui" / "demo-status-view.json"
ASSETS = ("index.html", "app.css", "app.js", "labels.json")


def scenario_names() -> list[str]:
    sys.path[:0] = [str(REPO / "tests" / "unit"), str(REPO / "src"), str(REPO / "runtime" / "src")]
    from test_status_view import SCENARIOS
    return ["loop"] + sorted(name for name in SCENARIOS if name != "loop")


def scenario_fixture(name: str, workdir: Path) -> Path:
    """A status read model for `name`, as `status --json` writes it."""
    if name == "loop":
        return DEMO
    import pytest
    from test_status_view import SCENARIOS, run_scenario

    if name not in SCENARIOS:
        raise SystemExit(f"unknown scenario: {name}")
    tmp = workdir / "scenario"
    tmp.mkdir()
    with pytest.MonkeyPatch.context() as monkeypatch, contextlib.redirect_stderr(io.StringIO()):
        _code, out, _err = run_scenario(name, tmp, monkeypatch, json_flag=True)
    fixture = workdir / f"{name}.json"
    fixture.write_text(out, encoding="utf-8")
    return fixture


def prototype_static(ui_serve) -> dict:
    """The served routes, with the prototype's bytes in place of `ui_static/`."""
    return {route: ((PROTOTYPE / name).read_bytes(), kind)
            for route, (name, kind) in ui_serve.STATIC_FILES.items()}


def main(argv=None) -> int:
    names = scenario_names()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8601)
    parser.add_argument("--scenario", default="loop", choices=names)
    parser.add_argument("--login-file", type=Path, required=True,
                        help="where the one-use login code is written (not the installed leaf)")
    args = parser.parse_args(argv)

    from azazel_nexus_runtime import ui_serve

    if not 0 < args.port < 65536:
        parser.error("port out of range")
    sock = socket.create_server(("127.0.0.1", args.port), backlog=16)
    with tempfile.TemporaryDirectory(prefix="obsidian-") as work:
        fixture = scenario_fixture(args.scenario, Path(work))
        app = ui_serve.build_app(sock, fixture=fixture, login_file=args.login_file)
        app.static = prototype_static(ui_serve)
        app.codes.tick(app.clock())
        stop = threading.Event()
        threading.Thread(target=ui_serve._rotate, args=(app, stop), daemon=True).start()
        server = ui_serve.AdoptedServer(sock, ui_serve.UiHandler, app)
        print(f"obsidian prototype: scenario {args.scenario}, http://127.0.0.1:{sock.getsockname()[1]}/",
              file=sys.stderr)
        try:
            server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
