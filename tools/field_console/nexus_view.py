"""Project the status read model into the Field COP's document (prototype helper).

Run by the field console with the Nexus venv's interpreter, never imported by
the console itself:

    /opt/azazel-nexus/venv/bin/python -I nexus_view.py [--path DIR]... [--fixture FILE]

It does what the Field COP's server does for its page (`ui_serve.LiveSource`
and `ui_model.project`, #535), with the installed code, so the dashboard
reads the same `azazel-nexus/ui-model/1` document and the same words:

* `azazel-nexus status --json` and `azazel-nexus setup --json`, called
  in-process exactly as `ui_serve.LiveSource` does (here as root, so the
  operator snapshots rather than the UI copies);
* the console's own reading of the host resources, passed on stdin, replaces
  the read model's `resources` section: the installed build may predate the
  CPU's temperature limits (#535);
* whether the observer timers are enabled, from their wants links (lstat only).

stdin: `{"served_at": ISO, "resources": {...} | null}`. stdout: the document.
Nothing is written to the host and no unit is touched.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
from pathlib import Path

WANTS_DIRECTORY = "/etc/systemd/system/timers.target.wants"
MAX_STDIN = 256 * 1024
MAX_FIXTURE = 4 * 1024 * 1024


def _cli(main, argv):
    """The JSON a CLI command prints, or None. Its exit code is not a verdict:
    `project` checks the schema."""

    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            main(argv, out=out, err=err)
    except (Exception, SystemExit):  # noqa: BLE001 - becomes a fixed reason code
        pass
    try:
        value = json.loads(out.getvalue())
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _observers(timers: dict) -> dict:
    root = Path(os.environ.get("AZAZEL_ROOT", "/"))
    states = {}
    for name, timer in timers.items():
        try:
            os.lstat(root / WANTS_DIRECTORY.lstrip("/") / timer)
            states[name] = "enabled"
        except FileNotFoundError:
            states[name] = "not_enabled"
        except OSError:
            states[name] = "unknown"
    return states


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="nexus_view")
    parser.add_argument("--path", action="append", default=[],
                        help="put DIR first on sys.path (a source tree, for a test or a demo)")
    parser.add_argument("--fixture", type=Path, default=None,
                        help="a saved status read model instead of this node")
    args = parser.parse_args(argv)
    sys.path[:0] = [str(p) for p in args.path]

    from azazel_nexus.ui_model import OBSERVER_TIMERS, browser_json, project

    raw = sys.stdin.buffer.read(MAX_STDIN + 1)
    payload = json.loads(raw) if raw and len(raw) <= MAX_STDIN else {}
    if not isinstance(payload, dict):
        payload = {}
    served_at = payload.get("served_at") if isinstance(payload.get("served_at"), str) else None

    if args.fixture is not None:
        text = args.fixture.read_bytes()[:MAX_FIXTURE + 1]
        view = json.loads(text) if len(text) <= MAX_FIXTURE else None
        setup, setup_reason, observers = None, "not_in_fixture", {}
        origin = {"kind": "fixture", "notice": "fixture: a saved read model, not this node's state"}
    else:
        from azazel_nexus.cli import main as cli

        view = _cli(cli, ["status", "--json"])
        setup = _cli(cli, ["setup", "--json"])
        setup_reason = None if setup is not None else "setup_read_failed"
        observers = _observers(OBSERVER_TIMERS)
        origin = {"kind": "live", "reader": "azazel-nexus status --json", "account": "root"}

    resources = payload.get("resources")
    if isinstance(view, dict) and isinstance(view.get("sections"), dict) and isinstance(resources, dict):
        view["sections"]["resources"] = resources

    model = project(view, origin=origin, served_at=served_at, setup=setup,
                    setup_reason=setup_reason, access={},
                    read_reason=None if isinstance(view, dict) else "status_read_failed",
                    observers=observers, capabilities={"handoff": False})
    # The installed build's projection may predate ADR-0020 and drop the
    # section; the console's own reading is then placed where #535 reads it.
    if (isinstance(model, dict) and isinstance(model.get("sections"), dict)
            and isinstance(resources, dict) and "resources" not in model["sections"]):
        model["sections"]["resources"] = resources
    sys.stdout.buffer.write(browser_json(model))
    return 0


if __name__ == "__main__":
    sys.exit(main())
