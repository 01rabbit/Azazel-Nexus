"""The production re-commissioning helper, as `az-opsd` sees it (ADR-0031 P1).

`az-opsd` runs as `azops` and does nothing as root. For a stage that needs
root it writes one request (`recommission_contract.REQUEST_FILE`, its own
state leaf, `0600`) and asks systemd to start one instance of
`azazel-recommission@.service` (`systemd_bus.HelperStarter`, which polkit
allows for exactly the fixed instances). The instance answers in
`recommission_contract.OUTPUT_DIRECTORY` (tmpfs, `root:azops 2750`): a
result naming the request's token, and for a stage that leaves a payload for
signing, a copy of it. An answer whose token is not this request's is not
this request's answer. Reboots go to login1 (`systemd_bus.Login1Rebooter`).
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from typing import Callable, Optional

from .ops_recommission import HelperAnswer
from .recommission_contract import (
    OUTPUT_DIRECTORY,
    PAYLOAD_FILES,
    REQUEST_FILE,
    REQUEST_SCHEMA,
    RESULT_SCHEMA,
    STEPS,
    helper_unit,
)

__all__ = ["SystemdHelper", "production_reboot"]

_RESULT_MAX = 4096
_PAYLOAD_MAX = 64 * 1024
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
#: How the helper's codes read to the run: a refusal for another reason than
#: the signature changed nothing, and the stage is offered again.
_CODES = {"done": "done", "signature_refused": "signature_refused",
          "refused": "failed", "failed": "failed"}


def _read_bounded(path: str, limit: int, owner_uid: int = 0) -> Optional[bytes]:
    """A regular file's bytes, owned by root, not writable by others; or None."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid or info.st_mode & 0o022
                or info.st_size > limit):
            return None
        data = os.read(fd, limit + 1)
        return data if len(data) <= limit else None
    except OSError:
        return None
    finally:
        os.close(fd)


class SystemdHelper:
    """`Helper` for `ops_recommission.Recommission`: requests, starts, answers."""

    available = True

    def __init__(self, *, start: Optional[Callable[[str], str]] = None,
                 request_path: str = REQUEST_FILE, output_dir: str = OUTPUT_DIRECTORY,
                 token: Callable[[], str] = lambda: os.urandom(8).hex(),
                 wait_s: float = 4.0, sleep: Callable[[float], None] = time.sleep,
                 owner_uid: int = 0):
        if start is None:
            from .systemd_bus import HelperStarter

            start = HelperStarter()
        self.start = start
        self.request_path = request_path
        self.output_dir = output_dir
        self.token = token
        self.wait_s = wait_s
        self.sleep = sleep
        self.owner_uid = owner_uid
        self._run: Optional[tuple[str, str]] = None

    def bind(self, run_id: str, mode: str) -> None:
        self._run = (run_id, mode)

    def _write_request(self, step: str, inputs: dict, token: str) -> None:
        run_id, mode = self._run
        request = {"schema": REQUEST_SCHEMA, "run_id": run_id, "token": token, "step": step,
                   "mode": mode, "roles": inputs.get("roles") if step == "draft" else None,
                   "purpose": inputs.get("purpose"),
                   "payload_sha256": inputs.get("payload_sha256"),
                   "signature": inputs.get("signature")}
        directory = os.path.dirname(self.request_path)
        temporary = os.path.join(directory, ".recommission-request.tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(json.dumps(request, sort_keys=True).encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.request_path)

    def step(self, name: str, inputs: dict) -> HelperAnswer:
        if name not in STEPS or self._run is None:
            return HelperAnswer("failed")
        token = self.token()
        try:
            self._write_request(name, inputs, token)
        except OSError:
            return HelperAnswer("failed")
        if self.start(helper_unit(name)) != "start_requested":
            return HelperAnswer("failed")
        if name != "abandon":
            return HelperAnswer("started")
        # Cancelling waits for its answer: putting files back takes moments.
        waited = 0.0
        while waited < self.wait_s:
            answer = self.result(name)
            if answer is not None:
                return answer
            self.sleep(0.25)
            waited += 0.25
        return HelperAnswer("failed")

    def result(self, name: str) -> Optional[HelperAnswer]:
        """The answer to this request for `name`, or None while there is none."""
        # The request this service wrote last (its own file, so a restart of
        # az-opsd between start and answer loses nothing).
        try:
            fd = os.open(self.request_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as handle:
                request = json.loads(handle.read(_RESULT_MAX).decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return None
        if not isinstance(request, dict) or request.get("step") != name:
            return None
        token, run_id = request.get("token"), request.get("run_id")
        raw = _read_bounded(os.path.join(self.output_dir, f"result-{name}.json"), _RESULT_MAX,
                             self.owner_uid)
        if raw is None:
            return None
        try:
            value = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        if (not isinstance(value, dict)
                or set(value) != {"schema", "run_id", "token", "step", "code", "awaiting"}
                or value["schema"] != RESULT_SCHEMA or value["token"] != token
                or value["run_id"] != run_id or value["step"] != name):
            return None  # an earlier request's answer, or not an answer at all
        code = _CODES.get(value["code"], "failed")
        awaiting = value["awaiting"] if code == "done" else None
        return HelperAnswer(code, awaiting)

    def payload(self, purpose: str) -> Optional[bytes]:
        if purpose not in PAYLOAD_FILES:
            return None
        return _read_bounded(os.path.join(self.output_dir, PAYLOAD_FILES[purpose]), _PAYLOAD_MAX,
                             self.owner_uid)


def production_reboot() -> str:
    from .systemd_bus import Login1Rebooter

    return Login1Rebooter()()
