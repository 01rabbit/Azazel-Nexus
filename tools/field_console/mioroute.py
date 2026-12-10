"""M.I.O. route settings for the field console (prototype).

Reads and writes the route file the M.I.O. advice prototype reads before each
incident (`tools/mio_advise.py`, `read_route_config`, ADR-0022 Decision 0):

    /etc/azazel/field-console/mio-route.json
    {"schema": "azazel-field-console/mio-route/v1",
     "route": "local" | "external" | "none", "models": [...]}

The vocabulary and the model allowlist are copied from mio_advise.py and must
stay identical: a file the advice prototype would refuse makes it use no
model. The console never offers `external`; it has no authorization path yet
(mio_advise refuses it with `external_route_not_authorized`).

Each change is written atomically as a root-owned 0644 file and appended to a
history file with the previous and the new value. The console only sets the
route; M.I.O. still decides nothing and Edge alone enforces.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Optional

ROUTE_SCHEMA = "azazel-field-console/mio-route/v1"
ROUTE_FILE = Path("/etc/azazel/field-console/mio-route.json")
HISTORY_FILE = Path("/var/lib/azazel/field-console/mio-route/history.jsonl")
ROUTE_FILE_BYTES = 4096
#: Same order and names as mio_advise.DEFAULT_MODELS / ALLOWED_MODELS.
DEFAULT_MODELS = ("qwen3.5:2b", "qwen3:1.7b")
ALLOWED_MODELS = frozenset(DEFAULT_MODELS)
ROUTES = ("local", "external", "none")
#: Routes the console lets an operator choose.
SELECTABLE = ("local", "none")
OLLAMA_TAGS = "http://127.0.0.1:11434/api/tags"


class RouteError(Exception):
    """A refused change; the message is shown to the operator."""


def _root_owned(info: os.stat_result) -> bool:
    return (stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH))


def read_current(path: Path = ROUTE_FILE, *, owner_ok=_root_owned) -> dict:
    """What the advice prototype will read: the same checks, the same outcome."""
    default = {"route": "local", "models": list(DEFAULT_MODELS), "source": "default"}
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return default
    except OSError:
        return {"route": None, "models": [], "source": "refused"}
    try:
        with os.fdopen(fd, "rb") as handle:
            if not owner_ok(os.fstat(handle.fileno())):
                raise ValueError
            raw = handle.read(ROUTE_FILE_BYTES + 1)
        value = json.loads(raw.decode("utf-8"))
        if (len(raw) > ROUTE_FILE_BYTES or type(value) is not dict
                or not {"schema", "route"} <= set(value) <= {"schema", "route", "models"}
                or value["schema"] != ROUTE_SCHEMA or value["route"] not in ROUTES):
            raise ValueError
        models = value.get("models", list(DEFAULT_MODELS))
        _check_models(models)
    except (OSError, ValueError, RecursionError, RouteError):
        return {"route": None, "models": [], "source": "refused"}
    return {"route": value["route"], "models": list(models), "source": "file"}


def _check_models(models) -> None:
    if (type(models) is not list or not models or len(set(models)) != len(models)
            or any(type(m) is not str or m not in ALLOWED_MODELS for m in models)):
        raise RouteError("モデルの指定が正しくありません。許可された一覧から、重複なく 1 つ以上選んでください。")


def installed_models(url: str = OLLAMA_TAGS, timeout: float = 2.0) -> Optional[list]:
    """Model names Ollama has on disk (loopback only); None when it does not answer."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as res:  # noqa: S310 - fixed loopback URL
            value = json.loads(res.read(256 * 1024).decode("utf-8"))
        return sorted({m["name"] for m in value.get("models", [])
                       if isinstance(m, dict) and isinstance(m.get("name"), str)})
    except Exception:  # noqa: BLE001 - "did not answer" is all the screen needs
        return None


def overview(*, path: Path = ROUTE_FILE, installed=installed_models, owner_ok=_root_owned) -> dict:
    present = installed()
    return {
        "current": read_current(path, owner_ok=owner_ok),
        "selectable": list(SELECTABLE),
        "allowed_models": [
            {"name": m, "installed": None if present is None else m in present}
            for m in DEFAULT_MODELS
        ],
        "ollama_answers": present is not None,
        "file": str(path),
    }


def validate(body: dict) -> dict:
    """The file content for a request, or RouteError."""
    if not isinstance(body, dict) or set(body) - {"route", "models"}:
        raise RouteError("送られた内容が読めません。")
    route = body.get("route")
    if route == "external":
        raise RouteError("外部の AI は、使う許可の仕組みができるまで選べません。")
    if route not in SELECTABLE:
        raise RouteError("使い方は「端末内モデル」か「モデルなし」から選んでください。")
    value = {"schema": ROUTE_SCHEMA, "route": route}
    if route == "local":
        models = body.get("models", list(DEFAULT_MODELS))
        _check_models(models)
        value["models"] = list(models)
    return value


def write(body: dict, *, path: Path = ROUTE_FILE, history: Path = HISTORY_FILE,
          now=time.time, chown=True) -> dict:
    """Validate, write atomically, record the change; returns the new state."""
    value = validate(body)
    before = read_current(path) if chown else read_current(path, owner_ok=lambda _i: True)
    data = (json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".mio-route-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), 0o644)
            if chown:
                os.fchown(handle.fileno(), 0, 0)
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    entry = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now())),
             "by": "field-console", "before": before,
             "after": {"route": value["route"], "models": value.get("models", [])}}
    history.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    with open(history, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    after = read_current(path) if chown else read_current(path, owner_ok=lambda _i: True)
    return {"current": after, "history": entry}


#: A one-off advice run on the demo incident with the route as saved, so an
#: operator sees a change take effect without waiting for a real incident.
#: Fixed argv, no operator input; the same account as the advice watch.
TRIAL_UNIT = "azazel-mio-trial"
TRIAL_ARGV = (
    "/usr/bin/systemd-run", f"--unit={TRIAL_UNIT}", "--collect", "--quiet",
    "--uid=azknowledge", "--gid=azknowledge",
    "--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict",
    "--property=ReadWritePaths=/var/lib/azazel/field-console/advice",
    "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
    "--property=RuntimeMaxSec=900",
    "/opt/azazel-nexus/venv/bin/python", "-I", "/opt/azazel-nexus/mio_advise.py",
    "--incident-file", "/opt/azazel-nexus/demo/demo-upstream-incident.json", "--write-dir",
)


def _run(argv):
    import subprocess
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)


def trial_state(run=_run) -> str:
    """`running` while the trial unit is active, otherwise `idle`."""
    out = run(("/usr/bin/systemctl", "is-active", f"{TRIAL_UNIT}.service"))
    return "running" if out.stdout.strip() in ("active", "activating") else "idle"


def trial_start(run=_run) -> dict:
    if trial_state(run) == "running":
        raise RouteError("前の試行がまだ終わっていません。終わってから試してください。")
    out = run(TRIAL_ARGV)
    if out.returncode != 0:
        raise RouteError("試行を始められませんでした。")
    return {"trial": "running", "route": read_current()}
