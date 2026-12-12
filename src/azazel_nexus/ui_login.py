"""The read-only UI's one-time login code, and `azazel-nexus ui-login` (U5).

The UI (`az-ui`, account `azui`) listens on loopback, which every account on
the host can reach, so even reading needs a login. The smallest login that
reuses an authorisation this node already has: the UI keeps a short-lived,
one-use code in a file only the `azazel-operator` group can read
(`/var/lib/azazel/run/ui-login`, `2750 azui:azazel-operator`), and an
operator reads it with `azazel-nexus ui-login` and types it into the page.

* **One use, `CODE_TTL_S` seconds.** The UI forgets a code when it is
  redeemed or expires, and publishes a fresh one.
* **Never in anything the server sees.** The code is typed into a form, or
  carried by the console launcher in the URL *fragment* (`#login=<code>`),
  which a browser never sends; either way it reaches the UI only in a POST
  body. The UI refuses a query string. The session that follows is an
  `HttpOnly; SameSite=Strict` cookie.
* **Read-only here.** This module and the command only read the file; the
  UI is its only writer. When no code is current the UI is not running
  (socket activation, e.g. after a reboot), and `ui-login` starts it the
  way any local account can, with one loopback connection that sends
  nothing (`ui_wake`), then waits for the code. Nothing here grants anything: a code is a login to
  a page that shows what `status --json` shows, and the page has no action.
* **`--raw`** prints the code alone, for the console launcher
  (`packaging/console/azazel-nexus-console`) and for an operator's own pipe
  over SSH. It reads the same file with the same checks, so it gives nobody
  a code that `ui-login` would not show them; its refusals go to stderr so
  that a pipe never receives anything but a code.
"""

from __future__ import annotations

import json
import math
import os
import re
import time
from pathlib import Path
from typing import Callable, Optional, TextIO

__all__ = [
    "CODE_ALPHABET", "CODE_LENGTH", "CODE_TTL_S", "LOGIN_CODE_BYTES", "SCHEMA", "WAKE_WAIT_S",
    "current_code", "format_code", "login_code_path", "normalize_code", "read_login_code", "run",
]

SCHEMA = "azazel-nexus/ui-login/1"

#: How long one code may be redeemed, at most.
CODE_TTL_S = 60

#: Upper-case letters and digits with the easily confused ones (0/O, 1/I/L, U)
#: removed: 30 symbols, so ten of them are about 49 bits.
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
CODE_LENGTH = 10

#: The file is a few hundred bytes; anything larger is refused.
LOGIN_CODE_BYTES = 1024

_CODE = re.compile(f"[{CODE_ALPHABET}]{{{CODE_LENGTH}}}")
_URL = re.compile(r"http://127\.0\.0\.1:[0-9]{1,5}/")


def login_code_path(root=None) -> Path:
    base = Path(os.environ.get("AZAZEL_ROOT", "/")) if root is None else Path(root)
    return base / "var/lib/azazel/run/ui-login/login-code.json"


def normalize_code(text) -> Optional[str]:
    """The code an operator typed, without spaces or hyphens; `None` if not one."""

    if not isinstance(text, str) or len(text) > 64:
        return None
    compact = re.sub(r"[\s-]", "", text).upper()
    return compact if _CODE.fullmatch(compact) else None


def format_code(code: str) -> str:
    """`ABCDEFGHJK` -> `ABCDE-FGHJK`, for reading aloud and typing."""

    half = CODE_LENGTH // 2
    return f"{code[:half]}-{code[half:]}"


def _number(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def read_login_code(raw: bytes) -> dict:
    """The strict reader of the UI's login code file. Raises `ValueError`."""

    if len(raw) > LOGIN_CODE_BYTES:
        raise ValueError("oversized")
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict) or set(value) != {"schema", "code", "issued_at",
                                                     "expires_at", "url"}:
        raise ValueError("shape")
    if value["schema"] != SCHEMA:
        raise ValueError("schema")
    if not (isinstance(value["code"], str) and _CODE.fullmatch(value["code"])):
        raise ValueError("code")
    if not (_number(value["issued_at"]) and _number(value["expires_at"])):
        raise ValueError("time")
    if not 0 < value["expires_at"] - value["issued_at"] <= CODE_TTL_S:
        raise ValueError("lifetime")
    if not (isinstance(value["url"], str) and _URL.fullmatch(value["url"])):
        raise ValueError("url")
    return value


#: How long `ui-login` waits for the UI it started to publish a code. The UI
#: publishes as it starts; this covers a slow first start after a reboot.
WAKE_WAIT_S = 35
POLL_S = 0.5

#: `time.sleep`, looked up at call time so that tests can replace it.
_sleep = time.sleep


def _denied(path: Path) -> bool:
    """True when this account may not even look into the code's directory."""

    try:
        os.stat(path)
    except PermissionError:
        return True
    except OSError:
        return False
    return False


def current_code(*, now: float, path: Optional[Path] = None) -> tuple[Optional[dict], str]:
    """The current code's record and `""`, or `None` and why there is none.

    The reason is one word: `denied` (not in the operator group), `missing`
    (no readable code), `future` (clock not trusted) or `expired`. The one
    reading of the code file that `ui-login` and `ui-login --raw` share: the
    strict reader, then the clock checks. Reads one file; writes nothing.
    """

    from .edge_loop_status import read_snapshot

    path = path or login_code_path()
    value = read_snapshot(path, read_login_code, LOGIN_CODE_BYTES)
    if value is None:
        return None, ("denied" if _denied(path) else "missing")
    if value["issued_at"] > now + 5:
        return None, "future"
    if int(value["expires_at"] - now) <= 0:
        return None, "expired"
    return value, ""


def _refusal(reason: str, port: Optional[int]) -> str:
    where = f"127.0.0.1:{port}" if port else "the UI's port"
    return {
        "denied": ("ui-login: no login code is readable: this account is not in the "
                   "azazel-operator group (after being added, log in again)."),
        "future": ("ui-login: the login code is dated in the future; the clock is not "
                   "trusted. No code is shown."),
        "bad_port": ("ui-login: AZAZEL_UI_PORT is not a port number; unset it to use "
                     "8443."),
        "not_listening": (f"ui-login: no login code is readable and nothing listens on "
                          f"{where}, so the UI cannot be started. An administrator "
                          "enables it with: sudo systemctl enable --now azazel-ui.socket"),
        "no_code": (f"ui-login: the UI was started but published no login code within "
                    f"{WAKE_WAIT_S} seconds, so it is failing to start or to write its "
                    "code. An administrator can see why with: "
                    "sudo journalctl -u azazel-ui.service -n 50"),
    }[reason]


def _wake_and_wait(*, path, clock, note) -> tuple[Optional[dict], str, Optional[int]]:
    """Start the socket-activated UI, then read until a fresh code appears."""

    from . import ui_wake

    port = ui_wake.ui_port()
    if port is None:
        return None, "bad_port", None
    if not ui_wake.wake_ui(port):
        return None, "not_listening", port
    note(f"ui-login: no current code; the UI was not running and is starting now. "
         f"Waiting up to {WAKE_WAIT_S} seconds for its first code...")
    reason = "no_code"
    for _ in range(int(WAKE_WAIT_S / POLL_S)):
        _sleep(POLL_S)
        value, reason = current_code(now=clock(), path=path)
        if value is not None:
            return value, "", port
        if reason in ("denied", "future"):
            return None, reason, port
    return None, "no_code", port


def run(out: TextIO, *, now: float, path: Optional[Path] = None,
        raw: bool = False, err: Optional[TextIO] = None,
        clock: Optional[Callable[[], float]] = None) -> int:
    """`azazel-nexus ui-login`: print the current code, or why there is none.

    A running UI always holds a current code (a new one every 30 seconds,
    each valid for 60). So when none is current the UI is not running --
    after a reboot, `azazel-ui.socket` has not been connected to yet -- and
    this starts it by opening one loopback connection (`ui_wake`), then waits
    up to `WAKE_WAIT_S` for its code. It writes nothing and contacts nothing
    else. A code it prints is one use and expires on its own. With `raw` the
    code is the only thing written to `out` (one line, no hyphen); progress
    and refusals go to `err`, so a pipe receives a code or nothing. The code
    is never written to `err`.
    """

    note_stream = err if err is not None else out
    value, reason = current_code(now=now, path=path)
    port = None
    if value is None and reason in ("missing", "expired"):
        value, reason, port = _wake_and_wait(
            path=path, clock=clock or time.time,
            note=lambda line: print(line, file=note_stream))
        if value is not None:
            now = (clock or time.time)()
    if value is None:
        print(_refusal(reason, port), file=(err if raw and err is not None else out))
        return 1
    if raw:
        print(value["code"], file=out)
        return 0
    remaining = int(value["expires_at"] - now)
    print(f"UI login code (one use, valid for {remaining} more seconds): "
          f"{format_code(value['code'])}", file=out)
    print(f"Open {value['url']} in a browser on this host and type the code there.",
          file=out)
    print("Type it only while `systemctl is-active azazel-ui.socket` says active: "
          "8443 is not a privileged port.", file=out)
    print("The code is never sent in a URL. The UI is read-only: it shows what "
          "`azazel-nexus status --json` shows and performs no action.", file=out)
    return 0
