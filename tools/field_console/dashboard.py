"""The field console's dashboard: the Field COP's field view (#535) as data.

`GET /api/dashboard` returns the `azazel-nexus/ui-model/1` document the Field
COP page reads, built by `nexus_view.py` under the Nexus venv's interpreter
with the installed `ui_model.project`. The console adds one thing of its own:
the host resources, read here as root with the Field COP's reader
(`host_resources.py`, copied from #535), because the installed build may not
carry the CPU's temperature limits yet.

Honesty: every value keeps the reader's own state. A group that was not read
is `unknown` with a fixed reason and its values are None; the page shows it
grey as 「未取得」 and never green. Colours are decided in the page
(`static/cop.js`), with the owner's thresholds (below 30% left red, below 60%
yellow, 60% and above green).
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, Sequence

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import host_resources  # noqa: E402

NEXUS_PYTHON = "/opt/azazel-nexus/venv/bin/python"
HELPER = HERE / "nexus_view.py"
UI_MODEL_SCHEMA = "azazel-nexus/ui-model/1"
HELPER_TIMEOUT_S = 45.0
MAX_DOCUMENT = 4 * 1024 * 1024
#: Shorter than the page's 5-second poll, so two tabs share one read.
CACHE_S = 4.0
#: As `status_view.RESOURCES_NOT_READ`: what the reader leaves out on purpose.
RESOURCES_NOT_READ = ("acpi_thermal_zones", "rapl_energy", "power_supply_identity",
                      "battery_design_capacity", "unit_cgroups", "processes")

#: Fixed reasons shown when the document cannot be built. No exception text and
#: no helper output reaches the page.
FAILURES = {
    "helper_unavailable": "Nexus の Python を起動できませんでした（未導入か、場所が違います）。",
    "helper_timeout": "状態の読み取りが時間内に終わりませんでした。",
    "helper_failed": "状態を読めませんでした（読み取りの処理が失敗しました）。",
    "document_invalid": "状態の形式が想定と違うため、表示に使いませんでした。",
}


def resources_section(root: Optional[Path] = None, now: Optional[float] = None) -> dict:
    """The `resources` section as `status_view._resources` builds it (ADR-0020),
    read now by this console. Display only: no threshold, no score."""

    groups = host_resources.read_resources(root)
    flat = [*groups["pressure"].values(), *(v for k, v in groups.items() if k != "pressure")]
    measured = any(group["status"] == "measured" for group in flat)
    return {"status": "measured" if measured else "unknown",
            "reason_code": None if measured else "no_resource_measured",
            **groups,
            "source": {"kind": "host_files_at_read", "reader": "field_console",
                       "observed_at": time.time() if now is None else now,
                       "not_read": list(RESOURCES_NOT_READ)}}


def _run(argv: Sequence[str], stdin: bytes, timeout: float) -> tuple[int, bytes]:
    try:
        done = subprocess.run(list(argv), input=stdin, capture_output=True, timeout=timeout,
                              check=False)
    except FileNotFoundError:
        return -1, b""
    except PermissionError:
        return -1, b""
    except subprocess.TimeoutExpired:
        return -2, b""
    return done.returncode, done.stdout


class Dashboard:
    """Builds and caches the document. One read at a time."""

    def __init__(self, *, python: str = NEXUS_PYTHON, paths: Sequence[str] = (),
                 fixture: Optional[Path] = None, resources_root: Optional[Path] = None,
                 run: Callable[[Sequence[str], bytes, float], tuple[int, bytes]] = _run,
                 clock: Callable[[], float] = time.time):
        self.python, self.paths, self.fixture = python, list(paths), fixture
        self.resources_root, self.run, self.clock = resources_root, run, clock
        self._lock = threading.Lock()
        self._cache: Optional[tuple[float, int, bytes]] = None

    def argv(self) -> list[str]:
        argv = [self.python, "-I", str(HELPER)]
        for path in self.paths:
            argv += ["--path", str(path)]
        if self.fixture is not None:
            argv += ["--fixture", str(self.fixture)]
        return argv

    def _build(self) -> tuple[int, bytes]:
        now = self.clock()
        served_at = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # A saved read model keeps its own resources: this host's are not its state.
        resources = None if self.fixture is not None else resources_section(self.resources_root, now)
        stdin = json.dumps({"served_at": served_at, "resources": resources}).encode("utf-8")
        rc, out = self.run(self.argv(), stdin, HELPER_TIMEOUT_S)
        if rc == -1:
            return self._failure("helper_unavailable")
        if rc == -2:
            return self._failure("helper_timeout")
        if rc != 0 or not out:
            return self._failure("helper_failed")
        if len(out) > MAX_DOCUMENT:
            return self._failure("document_invalid")
        try:
            value = json.loads(out)
        except ValueError:
            return self._failure("document_invalid")
        if not isinstance(value, dict) or value.get("schema") != UI_MODEL_SCHEMA:
            return self._failure("document_invalid")
        # The helper's bytes are `ui_model.browser_json`: no raw <, > or &.
        return 200, out

    @staticmethod
    def _failure(code: str) -> tuple[int, bytes]:
        body = {"error": FAILURES[code], "code": code}
        return 503, json.dumps(body, ensure_ascii=False).encode("utf-8")

    def document(self) -> tuple[int, bytes]:
        with self._lock:
            now = self.clock()
            if self._cache and 0 <= now - self._cache[0] < CACHE_S:
                return self._cache[1], self._cache[2]
            status, body = self._build()
            # As ui_serve: a document that says an observation is ready carries a
            # freshness budget of its own (≤ 2 s), so it is never served again.
            self._cache = None if _ready_route(body) else (now, status, body)
            return status, body


def _ready_route(body: bytes) -> bool:
    try:
        sections = json.loads(body).get("sections") or {}
    except (ValueError, AttributeError):
        return False
    return any(isinstance(sections.get(name), dict) and sections[name].get("available") is True
               for name in ("observation", "gateway_observation"))
