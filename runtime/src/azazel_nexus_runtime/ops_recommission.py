"""Re-commissioning from the operator console, as `az-opsd` runs it (ADR-0028 D6 b).

What this is
------------
The run's stages and their state, the payload waiting for a signature and
its SHA-256, the acceptance of a pasted detached signature bound to the
SHA-256 the operator saw, resumption after each reboot, and the record of
every step in the operations ledger (D5). [ADR-0031](../../../docs/adr/0031-console-recommissioning-signing.md)
was accepted on 2026-12-12: signing off the node (a), a fixed root oneshot
helper (P1), and a reboot `azops` asks login1 for (Q3).

Every step that needs root -- writing the commissioning draft, the reviews,
`generation-publish`, the activation request and install, the Knowledge Lite
trust enrollment -- goes to a `Helper`. Production's is
`ops_recommission_systemd.SystemdHelper`: it writes the request and starts
one instance of `azazel-recommission@.service`, and the answer arrives later
(`started`, then `result`), because a step can take longer than one console
request may wait. `tick` picks it up and records it with no session. Without
a helper (`AbsentHelper`, tests and a node without the unit) a start answers
`recommission_helper_absent` and nothing changes. No signing key is read,
held or created here; the operator signs off the node
(`tools/operator_sign.py`) and the product's own verifiers, run by the
helper, decide whether the signature is good.

Raw identity stays where it is
------------------------------
The commissioning draft and proposal carry raw interface identity and stay
in the encrypted commissioning directory (docs/commissioning.md). This
module keeps only a payload's purpose, SHA-256 and size; the bytes are asked
of the helper when the operator downloads them, and checked against the
SHA-256 before they are passed on.

Reboots and the activation pass
-------------------------------
The activation controller runs one pass per boot. A reboot stage is entered
only after this boot's pass has written its summary
(`/run/azazel-activation/last-pass`, root-owned `0644`), records this boot's
id, and asks for a reboot: production asks login1 from the next `tick`,
once the stage's result is in the ledger (ADR-0031 Q3); without that, the
operator restarts the machine. After the boot, `tick` -- called by `az-opsd` at
start, which the console's next request causes, and between requests --
sees a new boot id and that boot's pass summary, marks the stage done and
records that with no session. Nothing here starts a pass or a unit.

What changed since the signed commissioning
-------------------------------------------
`az-opsd` cannot read the signed record (encrypted, root only). What it can
say is what the console itself changed: network roles confirmed
(`net.confirm`) after the last re-commissioning it recorded as done. That is
`needed`, and those roles are what the run would ask to commission.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping, Optional

from .ops_contract import OPS_STATE_DIRECTORY

__all__ = [
    "AbsentHelper",
    "HelperAnswer",
    "MODES",
    "PAYLOAD_MAX_BYTES",
    "PURPOSE_FOR_STAGE",
    "RECOMMISSION_STATE",
    "Recommission",
    "Result",
    "STAGES",
    "SIGNED_BY_STAGE",
    "validate_mode",
    "validate_next",
]

RECOMMISSION_STATE = f"{OPS_STATE_DIRECTORY}/recommission.json"
STATE_SCHEMA = "azazel-ops-recommission/v1"

#: Every stage, in order. One press and one confirmation each (D7).
STAGES = ("draft", "proposal", "activation", "install", "reboot_1", "reboot_2",
          "knowledge", "verify")
MODES = {
    # Network roles changed: commission anew, then activation and Knowledge Lite.
    "full": STAGES,
    # Only the activation approval is renewed.
    "renew": ("activation", "install", "reboot_1", "reboot_2", "verify"),
}
#: The stages a helper runs as root (ADR-0031 P1); the rest run here.
HELPER_STAGES = ("draft", "proposal", "activation", "install", "knowledge")
REBOOT_STAGES = ("reboot_1", "reboot_2")
#: The payload a stage leaves for the operator to sign, by its approval purpose
#: (`operator_trust.ApprovalPurpose`, `tools/operator_sign.py --purpose`).
PURPOSE_FOR_STAGE = {
    "draft": "commissioning",
    "proposal": "commissioning-proposal",
    "activation": "activation",
}
#: The stage that consumes the signature of the payload the earlier stage left.
SIGNED_BY_STAGE = {"proposal": "commissioning", "activation": "commissioning-proposal",
                   "install": "activation"}
#: Once this stage is done, the installed activation approval has been
#: replaced: the run can no longer be called off, only finished.
NO_CANCEL_AFTER = "install"
#: Larger payloads are not offered through the console (the reply limit of
#: the operations socket is 64 KiB, base64 adds a third).
PAYLOAD_MAX_BYTES = 40 * 1024

_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_SIGNATURE = re.compile(r"[0-9a-f]{128}", re.ASCII)
_PURPOSES = frozenset(PURPOSE_FOR_STAGE.values())
#: Ledger result codes that end a run as finished.
DONE_CODES = ("recommission_done", "recommission_done_withheld")


class RecommissionInvalid(Exception):
    """Arguments this module does not accept. Nothing was done."""


def validate_mode(arguments: Mapping) -> dict:
    mode = arguments.get("mode")
    if set(arguments) != {"mode"} or type(mode) is not str or mode not in MODES:
        raise RecommissionInvalid("mode")
    return {"mode": mode}


def validate_next(arguments: Mapping) -> dict:
    """`{"stage"}`, or with `{"signature", "payload_sha256"}` (lowercase hex)."""

    keys = set(arguments)
    if keys not in ({"stage"}, {"stage", "signature", "payload_sha256"}):
        raise RecommissionInvalid("arguments")
    stage = arguments["stage"]
    if type(stage) is not str or stage not in STAGES:
        raise RecommissionInvalid("stage")
    out = {"stage": stage}
    if "signature" in keys:
        signature, digest = arguments["signature"], arguments["payload_sha256"]
        if (type(signature) is not str or not _SIGNATURE.fullmatch(signature)
                or type(digest) is not str or not _HEX64.fullmatch(digest)):
            raise RecommissionInvalid("signature")
        out.update(signature=signature, payload_sha256=digest)
    return out


@dataclass(frozen=True)
class Result:
    code: str
    #: `ok`, `refused` (nothing changed) or `failed`.
    exit_status: str
    data: Optional[dict] = None
    #: Written to the ledger's result record; never a signature, payload or secret.
    record: Optional[dict] = None


@dataclass(frozen=True)
class HelperAnswer:
    """What the privileged helper reports for one step.

    `code` is one of `done`, `signature_refused`, `failed`, `absent`, or
    `started`: the step runs on, and `Helper.result(name)` answers later
    (None while it runs). `awaiting` is the payload the step left for
    signing: `{"purpose", "sha256", "size"}`.
    """

    code: str
    awaiting: Optional[dict] = None


class AbsentHelper:
    """The production helper until ADR-0031 is decided: there is none."""

    available = False

    def step(self, name: str, inputs: dict) -> HelperAnswer:
        return HelperAnswer("absent")

    def payload(self, purpose: str) -> Optional[bytes]:
        return None


def _iso(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z")


def production_boot_id() -> Optional[str]:
    from azazel_nexus.boot_id import BootIdRefused, read_current_boot_id

    try:
        return read_current_boot_id()
    except (BootIdRefused, OSError):
        return None


def production_pass(boot_id: Optional[str]) -> Optional[dict]:
    """This boot's activation pass summary, or None (not yet, refused, stale)."""
    from azazel_nexus.activation_pass_summary import observe_pass_summary

    observed = observe_pass_summary(Path("/"), boot_id=boot_id)
    return observed["summary"] if observed["status"] == "read" else None


def _valid_awaiting(value) -> bool:
    return (isinstance(value, dict) and set(value) == {"purpose", "sha256", "size"}
            and value["purpose"] in _PURPOSES and type(value["sha256"]) is str
            and bool(_HEX64.fullmatch(value["sha256"])) and type(value["size"]) is int
            and 0 < value["size"] <= 65536)


def _valid_state(value) -> bool:
    if not isinstance(value, dict) or value.get("schema") != STATE_SCHEMA:
        return False
    mode = value.get("mode")
    stages = value.get("stages")
    if mode not in MODES or not isinstance(stages, list):
        return False
    if [s.get("name") if isinstance(s, dict) else None for s in stages] != list(MODES[mode]):
        return False
    if any(s.get("status") not in ("todo", "done", "rebooting", "working") for s in stages):
        return False
    awaiting = value.get("awaiting")
    reboot = value.get("reboot")
    working = value.get("working")
    return (value.get("status") in ("running", "done", "cancelled")
            and type(value.get("run_id")) is str
            and (awaiting is None or _valid_awaiting(awaiting))
            and (reboot is None or (isinstance(reboot, dict) and type(reboot.get("boot_id")) is str
                                    and reboot.get("stage") in REBOOT_STAGES
                                    and type(reboot.get("ask", False)) is bool))
            and (working is None or (isinstance(working, dict)
                                     and working.get("stage") in HELPER_STAGES
                                     and type(working.get("since")) in (int, float))))


class Recommission:
    """The run: state on disk, verbs, and the resume after a reboot."""

    def __init__(self, *, ledger_events: Callable[[], list], helper=None,
                 state_path: str = RECOMMISSION_STATE,
                 net_pending: Callable[[], bool] = lambda: False,
                 boot_id: Callable[[], Optional[str]] = production_boot_id,
                 activation_pass: Callable[[Optional[str]], Optional[dict]] = production_pass,
                 reboot: Optional[Callable[[], str]] = None,
                 clock: Callable[[], float] = time.time,
                 run_id: Callable[[], str] = lambda: os.urandom(8).hex()):
        self.ledger_events = ledger_events
        self.helper = helper if helper is not None else AbsentHelper()
        self.state_path = state_path
        self.net_pending = net_pending
        self.boot_id = boot_id
        self.activation_pass = activation_pass
        #: None: the operator restarts the machine. Otherwise called from
        #: `tick` and answers `reboot_requested` or a refusal code.
        self.reboot = reboot
        self.clock = clock
        self.run_id = run_id

    # -- state file -----------------------------------------------------------

    def _load(self):
        """The run, None, or "corrupt"."""
        try:
            fd = os.open(self.state_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as handle:
                value = json.loads(handle.read(1 << 16).decode("utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return "corrupt"
        return value if _valid_state(value) else "corrupt"

    def _save(self, value: dict) -> bool:
        directory = os.path.dirname(self.state_path)
        temporary = os.path.join(directory, ".recommission.tmp")
        value["updated_at"] = _iso(self.clock())
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write((json.dumps(value, sort_keys=True) + "\n").encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.state_path)
            dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
            return True
        except OSError:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            return False

    @staticmethod
    def _current(run: dict) -> Optional[dict]:
        return next((s for s in run["stages"] if s["status"] != "done"), None)

    # -- what changed ---------------------------------------------------------

    def changes(self) -> dict:
        """Roles confirmed in the console after the last finished run it recorded."""
        confirmed_at = roles = completed_at = None
        try:
            events = self.ledger_events()
        except Exception:  # noqa: BLE001 - shown as unknown, never guessed
            return {"needed": None, "roles_confirmed_at": None, "confirmed_roles": None,
                    "last_completed_at": None}
        for event in events:
            if not isinstance(event, dict) or event.get("event_type") != "ops.result":
                continue
            if event.get("verb") == "net.confirm" and event.get("result") == "net_confirmed":
                detail = event.get("detail")
                if isinstance(detail, dict) and isinstance(detail.get("roles"), dict):
                    confirmed_at, roles = event.get("at"), detail["roles"]
            elif event.get("verb") == "recommission.next" and event.get("result") in DONE_CODES:
                completed_at = event.get("at")
        needed = bool(confirmed_at) and (completed_at is None or str(confirmed_at) > str(completed_at))
        return {"needed": needed, "roles_confirmed_at": confirmed_at,
                "confirmed_roles": roles if needed else None, "last_completed_at": completed_at}

    # -- verbs ---------------------------------------------------------------

    def _public(self, run) -> Optional[dict]:
        if run is None:
            return None
        if run == "corrupt":
            return {"unreadable": True}
        current = self._current(run)
        return {"mode": run["mode"], "status": run["status"], "started_at": run.get("started_at"),
                "updated_at": run.get("updated_at"),
                "stages": [{"name": s["name"], "status": s["status"], "at": s.get("at")}
                           for s in run["stages"]],
                "current": current["name"] if current and run["status"] == "running" else None,
                "awaiting": dict(run["awaiting"]) if run.get("awaiting") else None,
                "waiting_for_boot": bool(run.get("reboot")),
                "working": bool(run.get("working")),
                "last": run.get("last"), "result": run.get("result"),
                "cancellable": run["status"] == "running" and self._cancellable(run)}

    def state(self, arguments: dict) -> Result:
        return Result("recommission_state_read", "ok", {
            "run": self._public(self._load()),
            **self.changes(),
            "helper": "available" if getattr(self.helper, "available", False) else "absent",
            "reboot": "by_hand" if self.reboot is None else "automatic",
            "net_pending": bool(self.net_pending()),
        })

    def start(self, arguments: dict) -> Result:
        mode = arguments["mode"]
        run = self._load()
        if run == "corrupt":
            return Result("recommission_state_unreadable", "refused")
        if run is not None and run["status"] == "running":
            return Result("recommission_running", "refused")
        if self.net_pending():
            return Result("net_pending", "refused")
        if not getattr(self.helper, "available", False):
            return Result("recommission_helper_absent", "refused", record={"mode": mode})
        changes = self.changes()
        if mode == "full" and not changes["confirmed_roles"]:
            return Result("recommission_no_roles", "refused", record={"mode": mode})
        now = self.clock()
        run = {"schema": STATE_SCHEMA, "run_id": self.run_id(), "mode": mode, "status": "running",
               "started_at": _iso(now),
               "stages": [{"name": n, "status": "todo", "at": None} for n in MODES[mode]],
               "roles": changes["confirmed_roles"] if mode == "full" else None,
               "awaiting": None, "reboot": None, "last": None, "result": None}
        if not self._save(run):
            return Result("recommission_not_saved", "refused", record={"mode": mode})
        result = self._run_stage(run, MODES[mode][0], {})
        record = {"mode": mode, "run_id": run["run_id"], "roles": run["roles"],
                  **(result.record or {})}
        return Result(result.code, result.exit_status, result.data, record)

    def next(self, arguments: dict) -> Result:
        run = self._load()
        if run == "corrupt":
            return Result("recommission_state_unreadable", "refused")
        if run is None or run["status"] != "running":
            return Result("recommission_not_running", "refused")
        current = self._current(run)
        if current is None or current["name"] != arguments["stage"]:
            return Result("recommission_stage_changed", "refused")
        if current["status"] == "rebooting":
            return Result("recommission_reboot_by_hand", "refused",
                          record={"stage": current["name"], "run_id": run["run_id"]})
        if current["status"] == "working":
            return Result("recommission_step_running", "refused",
                          record={"stage": current["name"], "run_id": run["run_id"]})
        result = self._run_stage(run, current["name"], arguments)
        record = {"run_id": run["run_id"], **(result.record or {})}
        return Result(result.code, result.exit_status, result.data, record)

    def payload(self, arguments: dict) -> Result:
        run = self._load()
        if run == "corrupt":
            return Result("recommission_state_unreadable", "refused")
        awaiting = run.get("awaiting") if isinstance(run, dict) and run["status"] == "running" else None
        if not awaiting:
            return Result("recommission_nothing_to_sign", "refused")
        record = {"purpose": awaiting["purpose"], "payload_sha256": awaiting["sha256"],
                  "run_id": run["run_id"]}
        if awaiting["size"] > PAYLOAD_MAX_BYTES:
            return Result("recommission_payload_too_large", "refused", record=record)
        try:
            data = self.helper.payload(awaiting["purpose"])
        except Exception:  # noqa: BLE001 - a fixed code
            data = None
        if type(data) is not bytes or hashlib.sha256(data).hexdigest() != awaiting["sha256"]:
            return Result("recommission_payload_unavailable", "failed", record=record)
        return Result("recommission_payload_ready", "ok", {
            "purpose": awaiting["purpose"], "payload_sha256": awaiting["sha256"],
            "size": len(data), "file_name": f"{awaiting['purpose']}-{awaiting['sha256'][:12]}.json",
            "payload_base64": base64.b64encode(data).decode("ascii")}, record)

    def _cancellable(self, run: dict) -> bool:
        return not any(s["name"] == NO_CANCEL_AFTER and s["status"] == "done"
                       for s in run["stages"]) and not run.get("reboot")

    def cancel(self, arguments: dict) -> Result:
        run = self._load()
        if run == "corrupt":
            return Result("recommission_state_unreadable", "refused")
        if run is None or run["status"] != "running":
            return Result("recommission_not_running", "refused")
        if run.get("working"):
            return Result("recommission_step_running", "refused", record={"run_id": run["run_id"]})
        if not self._cancellable(run):
            return Result("recommission_cannot_cancel", "refused", record={"run_id": run["run_id"]})
        record = {"run_id": run["run_id"],
                  "done": [s["name"] for s in run["stages"] if s["status"] == "done"]}
        if record["done"]:
            # The helper may have moved the previous commissioning aside:
            # it puts it back (ADR-0031 P1). Nothing done, nothing to undo.
            answer = self._helper("abandon", {}, run)
            if answer.code != "done":
                return Result("recommission_cancel_failed", "failed",
                              record={**record, "helper": answer.code})
        run["status"] = "cancelled"
        run["awaiting"] = None
        run["last"] = {"code": "recommission_cancelled", "at": _iso(self.clock())}
        if not self._save(run):
            return Result("recommission_not_saved", "failed", record=record)
        return Result("recommission_cancelled", "ok", record=record)

    # -- stages ----------------------------------------------------------------

    def _helper(self, name: str, inputs: dict, run: dict) -> HelperAnswer:
        try:
            bind = getattr(self.helper, "bind", None)
            if bind is not None:
                bind(run["run_id"], run["mode"])
            answer = self.helper.step(name, inputs)
        except Exception:  # noqa: BLE001 - recorded as a fixed code
            return HelperAnswer("failed")
        return self._checked(answer, started=name != "abandon")

    @staticmethod
    def _checked(answer, *, started: bool) -> HelperAnswer:
        codes = ("done", "signature_refused", "failed", "absent") + (("started",) if started else ())
        if not isinstance(answer, HelperAnswer) or answer.code not in codes:
            return HelperAnswer("failed")
        if answer.awaiting is not None and not _valid_awaiting(answer.awaiting):
            return HelperAnswer("failed")
        return answer

    def _finish(self, run: dict, stage: dict, code: str, exit_status: str,
                record: dict, *, done: bool) -> Result:
        now = _iso(self.clock())
        if done:
            stage["status"] = "done"
            stage["at"] = now
        run["last"] = {"code": code, "at": now}
        if not self._save(run):
            return Result("recommission_not_saved", "failed", record=record)
        return Result(code, exit_status, record=record)

    def _answer(self, run: dict, stage: dict, answer: HelperAnswer, record: dict) -> Result:
        """Apply what the helper answered for `stage` (at once, or later in `tick`)."""
        name = stage["name"]
        record["helper"] = answer.code
        run["working"] = None
        if stage["status"] == "working":
            stage["status"] = "todo"
        if answer.code == "absent":
            return self._finish(run, stage, "recommission_helper_absent", "refused", record,
                                done=False)
        if answer.code == "signature_refused":
            return self._finish(run, stage, "recommission_signature_refused", "refused",
                                record, done=False)
        if answer.code != "done":
            return self._finish(run, stage, "recommission_step_failed", "failed", record,
                                done=False)
        expects = PURPOSE_FOR_STAGE.get(name)
        if expects is not None and (answer.awaiting is None
                                    or answer.awaiting["purpose"] != expects):
            return self._finish(run, stage, "recommission_step_failed", "failed", record,
                                done=False)
        run["awaiting"] = dict(answer.awaiting) if expects is not None else None
        if expects is not None:
            record["awaiting"] = dict(answer.awaiting)
            return self._finish(run, stage, "recommission_sign_needed", "ok", record, done=True)
        return self._finish(run, stage, "recommission_stage_done", "ok", record, done=True)

    def _run_stage(self, run: dict, name: str, arguments: Mapping) -> Result:
        stage = next(s for s in run["stages"] if s["name"] == name)
        record = {"stage": name}
        needs = SIGNED_BY_STAGE.get(name)
        if name == "activation" and run["mode"] == "renew":
            needs = None
        inputs: dict = {}
        if needs is not None:
            awaiting = run.get("awaiting")
            if not awaiting or awaiting["purpose"] != needs:
                return Result("recommission_state_unreadable", "refused", record=record)
            if "signature" not in arguments:
                return Result("recommission_signature_missing", "refused", record=record)
            if arguments["payload_sha256"] != awaiting["sha256"]:
                return Result("recommission_payload_changed", "refused",
                              record={**record, "payload_sha256": arguments["payload_sha256"]})
            inputs = {"purpose": needs, "payload_sha256": awaiting["sha256"],
                      "signature": arguments["signature"]}
            record.update(payload_sha256=awaiting["sha256"],
                          signature_sha256=hashlib.sha256(
                              bytes.fromhex(arguments["signature"])).hexdigest())
        elif "signature" in arguments:
            return Result("request_refused", "refused", record=record)

        if name in HELPER_STAGES:
            if name == "draft":
                inputs = {"roles": run.get("roles") or {}}
            answer = self._helper(name, inputs, run)
            if answer.code == "started":
                run["working"] = {"stage": name, "since": self.clock()}
                stage["status"] = "working"
                record["helper"] = "started"
                return self._finish(run, stage, "recommission_step_started", "ok", record,
                                    done=False)
            return self._answer(run, stage, answer, record)

        if name in REBOOT_STAGES:
            boot = self.boot_id()
            if boot is None:
                return Result("recommission_boot_unknown", "refused", record=record)
            if self.activation_pass(boot) is None:
                # This boot's one pass has not finished: a reboot now would cut it.
                return Result("recommission_pass_running", "refused", record=record)
            automatic = self.reboot is not None
            run["reboot"] = {"stage": name, "boot_id": boot, "ask": automatic}
            stage["status"] = "rebooting"
            stage["at"] = _iso(self.clock())
            record["boot"] = "recorded"
            # The reboot itself is asked for by the next `tick`, after this
            # result is in the ledger: a reboot now could cut the record.
            return self._finish(run, stage, "recommission_reboot_soon" if automatic
                                else "recommission_reboot_by_hand", "ok", record, done=False)

        # verify: this boot's pass, after the reboots.
        boot = self.boot_id()
        summary = self.activation_pass(boot) if boot else None
        if summary is None:
            return Result("recommission_pass_running", "refused", record=record)
        withheld = [{"unit": w["unit"], "reason": w["reason"]} for w in summary.get("withheld", [])]
        failed_checks = summary.get("failed_health_checks") or []
        verdict = {"granted": len(summary.get("granted", [])), "withheld": withheld,
                   "failed_health_checks": list(failed_checks),
                   "missing_producers": list(summary.get("missing_producers", []))}
        code = "recommission_done" if not withheld and not failed_checks else "recommission_done_withheld"
        run["result"] = verdict
        run["status"] = "done"
        record["verdict"] = verdict
        return self._finish(run, stage, code, "ok", record, done=True)

    # -- resume after a reboot ----------------------------------------------------

    def due(self) -> bool:
        run = self._load()
        if not isinstance(run, dict) or run["status"] != "running" or not run.get("reboot"):
            return False
        boot = self.boot_id()
        return boot is not None and boot != run["reboot"]["boot_id"]

    def tick(self, unattended: Callable[[str, dict, Callable[[], Result]], None]) -> None:
        """Called between requests: a helper's answer, the reboot, the resume after it."""
        run = self._load()
        if isinstance(run, dict) and run["status"] == "running":
            if run.get("working"):
                self._tick_working(run, unattended)
                return
            reboot = run.get("reboot")
            if reboot and reboot.get("ask") and self.boot_id() == reboot["boot_id"]:
                self._tick_reboot(run, unattended)
                return
        if not self.due():
            return
        run = self._load()
        boot = self.boot_id()
        if self.activation_pass(boot) is None:
            return  # the pass of this boot has not finished; tried again next tick
        name = run["reboot"]["stage"]

        def resume() -> Result:
            stage = next(s for s in run["stages"] if s["name"] == name)
            run["reboot"] = None
            return self._finish(run, stage, "recommission_stage_done", "ok",
                                {"stage": name, "run_id": run["run_id"], "reason": "boot"},
                                done=True)

        unattended("recommission.next", {"stage": name, "reason": "boot"}, resume)

    #: A helper step that has not answered after this long has failed: the
    #: unit's own limit is 15 minutes (`TimeoutStartSec`).
    WORKING_LIMIT_S = 20 * 60

    def _tick_working(self, run: dict, unattended) -> None:
        name = run["working"]["stage"]
        try:
            answer = self.helper.result(name)
        except Exception:  # noqa: BLE001 - tried again next tick
            answer = None
        if answer is None:
            if self.clock() - run["working"]["since"] < self.WORKING_LIMIT_S:
                return
            answer = HelperAnswer("failed")
        answer = self._checked(answer, started=False)
        stage = next(s for s in run["stages"] if s["name"] == name)

        def apply() -> Result:
            result = self._answer(run, stage, answer, {"stage": name})
            return Result(result.code, result.exit_status, result.data,
                          {"run_id": run["run_id"], "reason": "helper", **(result.record or {})})

        unattended("recommission.next", {"stage": name, "reason": "helper"}, apply)

    def _tick_reboot(self, run: dict, unattended) -> None:
        name = run["reboot"]["stage"]

        def ask() -> Result:
            run["reboot"]["ask"] = False
            record = {"stage": name, "run_id": run["run_id"], "reason": "reboot"}
            if not self._save(run):
                return Result("recommission_not_saved", "failed", record=record)
            try:
                code = self.reboot()
            except Exception:  # noqa: BLE001 - a fixed code
                code = "reboot_refused"
            record["reboot"] = code if code in (
                "reboot_requested", "reboot_refused", "bus_unavailable") else "reboot_refused"
            if record["reboot"] == "reboot_requested":
                return Result("recommission_reboot_requested", "ok", record=record)
            # Not accepted (an inhibitor, polkit, no bus): the operator restarts.
            return Result("recommission_reboot_by_hand", "failed", record=record)

        unattended("recommission.next", {"stage": name, "reason": "reboot"}, ask)
