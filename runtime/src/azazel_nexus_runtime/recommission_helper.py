"""`az-recommission-step STEP`: one root step of console re-commissioning (ADR-0031).

What it is
----------
The second and last root unit (`hardening.ROOT_UNITS`, owner decision
2026-12-12, AGENTS.md): `azazel-recommission@STEP.service`, a oneshot whose
only argument is the instance name. `az-opsd` (`azops`) starts an instance
through systemd's D-Bus, which polkit allows for exactly the instances of
`recommission_contract.STEPS`. This program

1. refuses any argv but one step of `STEPS`, and a non-root caller;
2. reads `recommission_contract.REQUEST_FILE` -- owned by `azops`, a regular
   file of bounded size -- and refuses it unless it is exactly the request
   shape for that step (no path, no command, no free text: roles from a
   fixed vocabulary, a SHA-256, a 64-byte signature as hex);
3. runs that one step with the product's own code, in process, with no shell
   and no other program: the commissioning wizard with the console's roles
   (`commission_cli.run_commission_from_roles`), `commission-review`,
   `proposal-export`, `proposal-review`, `az-activation generation-publish`,
   `request` and `install`, and `trust-enroll`. Every verifier is the one the
   terminal procedure uses. The operator's press and confirmation in the
   console stand for the typed confirmation words (ADR-0028 D7); nothing
   else is skipped;
4. writes one result (`result-STEP.json`) and, for a stage that needs a
   signature, a copy of the payload, into `OUTPUT_DIRECTORY` (tmpfs,
   `root:azops 0750`; the copies `0640`), for `az-opsd` to read.

It never holds, reads or creates a signing key: every signature comes from
the operator's workstation through the console (ADR-0031 (a)).

What it moves, and where it keeps it
------------------------------------
`draft` moves the retained commissioning inputs (draft, proposal, their
signatures, the Knowledge Lite enrollment request, and the reviewed
signature under `/etc/azazel/mio-profile/`) into
`/etc/azazel/commissioning/archive-RUN/previous/` -- inside the encrypted
directory, nothing deleted -- because the product refuses to re-propose over
retained proposal state (docs/commissioning.md). `abandon` (cancel before
the approval is replaced) moves what the run created into
`archive-RUN/abandoned-N/` and puts `previous/` back. `knowledge` moves the
Knowledge Lite trust root's contents into
`/var/lib/azazel/lite-trust.previous-RUN/` before the new enrollment, which
is the previous request with the new commissioning digest.
"""

from __future__ import annotations

import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from .recommission_contract import (
    OUTPUT_DIRECTORY,
    PAYLOAD_FILES,
    REQUEST_FILE,
    REQUEST_SCHEMA,
    RESULT_CODES,
    RESULT_SCHEMA,
    STEPS,
    result_file,
)

__all__ = ["HelperRefused", "Request", "check_request", "commissioning_roles", "main",
           "run_step"]

_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_SIG = re.compile(r"[0-9a-f]{128}", re.ASCII)
_RUN = re.compile(r"[0-9a-f]{16}", re.ASCII)
_IFNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,14}", re.ASCII)
_REQUEST_MAX = 4096
_OPS_ROLES = ("external", "internal", "unused")
#: The step that consumes each purpose's signature.
_SIGNED_AT = {"proposal": "commissioning", "activation": "commissioning-proposal",
              "install": "activation"}
#: The retained commissioning inputs `draft` moves aside (docs/commissioning.md).
RETAINED = ("commissioning-draft.json", "commissioning-draft.sig",
            "commissioning-proposal.json", "commissioning-proposal.expected.json",
            "commissioning-proposal.sig", "lite-enrollment.json", "console-roles.json")
MIO_PROFILE_SIGNATURE = Path("/etc/azazel/mio-profile/commissioning-proposal.sig")
LITE_TRUST = Path("/var/lib/azazel/lite-trust")


class HelperRefused(Exception):
    """The argv, the caller or the request is not what this program accepts.

    `ids` is the request's `(run_id, token)` when the file was az-opsd's own
    and those two were well formed, so the refusal can still be answered.
    """

    def __init__(self, message: str, ids: Optional[tuple[str, str]] = None):
        super().__init__(message)
        self.ids = ids


# -- the request ------------------------------------------------------------------


class Request(dict):
    """A checked request: `run_id`, `token`, `step`, `mode`, and its step's fields."""


def check_request(value, step: str) -> Request:
    keys = {"schema", "run_id", "token", "step", "mode", "roles", "purpose",
            "payload_sha256", "signature"}
    if not isinstance(value, dict) or set(value) != keys or value["schema"] != REQUEST_SCHEMA:
        raise HelperRefused("request shape")
    if value["step"] != step or step not in STEPS:
        raise HelperRefused("request step")
    if (type(value["run_id"]) is not str or not _RUN.fullmatch(value["run_id"])
            or type(value["token"]) is not str or not _RUN.fullmatch(value["token"])
            or value["mode"] not in ("full", "renew")):
        raise HelperRefused("request run")
    roles = value["roles"]
    if step == "draft":
        if (not isinstance(roles, dict) or not 0 < len(roles) <= 32
                or any(type(k) is not str or not _IFNAME.fullmatch(k) or v not in _OPS_ROLES
                       for k, v in roles.items())
                or list(roles.values()).count("external") != 1 or value["mode"] != "full"):
            raise HelperRefused("request roles")
    elif roles is not None:
        raise HelperRefused("request roles")
    signed = _SIGNED_AT.get(step)
    if step == "activation" and value["mode"] == "renew":
        signed = None
    if step in ("draft", "knowledge", "proposal") and value["mode"] != "full":
        raise HelperRefused("request mode")
    if signed is None:
        if (value["purpose"], value["payload_sha256"], value["signature"]) != (None, None, None):
            raise HelperRefused("request signature")
    elif (value["purpose"] != signed or type(value["payload_sha256"]) is not str
          or not _HEX64.fullmatch(value["payload_sha256"])
          or type(value["signature"]) is not str or not _SIG.fullmatch(value["signature"])):
        raise HelperRefused("request signature")
    return Request(value)


def read_request(path: str, owner_uid: int, step: str) -> Request:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        raise HelperRefused("request absent") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid or info.st_nlink != 1
                or info.st_mode & 0o077 or info.st_size > _REQUEST_MAX):
            raise HelperRefused("request protection")
        raw = os.read(fd, _REQUEST_MAX + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise HelperRefused("request json") from None
    try:
        return check_request(value, step)
    except HelperRefused as error:
        ids = None
        if isinstance(value, dict):
            run_id, token = value.get("run_id"), value.get("token")
            if (type(run_id) is str and _RUN.fullmatch(run_id)
                    and type(token) is str and _RUN.fullmatch(token)):
                ids = (run_id, token)
        raise HelperRefused(str(error), ids) from None


def commissioning_roles(roles: dict, wireless: Callable[[str], bool]) -> dict:
    """The console's roles as commissioning roles (docs/commissioning.md).

    external -> `wan`; internal -> `protected_ap` for a radio, otherwise
    `protected_wired`; unused -> `skip`. Nothing is inferred beyond the
    device's kind.
    """
    out = {}
    for name, role in roles.items():
        if role == "external":
            out[name] = "wan"
        elif role == "internal":
            out[name] = "protected_ap" if wireless(name) else "protected_wired"
        else:
            out[name] = "skip"
    return out


# -- the node: the product's own code, one function per call ----------------------------


class Node:
    """What a step calls on the node. Tests replace it; production is the product."""

    commissioning_dir = Path("/etc/azazel/commissioning")
    output_dir = Path(OUTPUT_DIRECTORY)
    mio_profile_signature = MIO_PROFILE_SIGNATURE
    lite_trust = LITE_TRUST
    lite_trust_archive_parent = Path("/var/lib/azazel")

    def wireless(self, name: str) -> bool:
        base = Path("/sys/class/net") / name
        return (base / "wireless").exists() or (base / "phy80211").exists()

    def operator(self) -> Optional[str]:
        """The one enrolled, unrevoked operator (ADR-0031 Q5), or None."""
        from azazel_nexus.operator_store import load_operator_trust

        trust = load_operator_trust()
        active = sorted(k for k in trust.public_keys if k not in trust.revoked)
        return active[0] if len(active) == 1 else None

    def azcommission_gid(self) -> int:
        return grp.getgrnam("azcommission").gr_gid

    def commission(self, roles: dict, operator: str) -> int:
        from .commission_cli import run_commission_from_roles

        at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return run_commission_from_roles(roles, operator=operator, at=at, out=sys.stderr)

    def commission_review(self, operator: str) -> int:
        from .commission_cli import main as commission_main

        return commission_main(["commission-review", "--operator", operator])

    def proposal_export(self, operator: str, ceiling: str) -> int:
        from .commission_cli import _PermanentAddresses
        from .proposal_export import run

        return run(operator, _PermanentAddresses(), console_ceiling=ceiling)

    def proposal_review(self, operator: str) -> int:
        from .commission_cli import _PermanentAddresses
        from .proposal_review import run

        return run(operator, current_hardware=True, addresses=_PermanentAddresses())

    def generation_publish(self) -> int:
        from .activation_cli import run_generation_publish

        return run_generation_publish(source=sys.stdin, out=sys.stderr, console=True)

    def activation_request(self, operator: str, run_id: str, out_path: Path) -> int:
        from .activation_cli import _load_policy, run_request
        from .activation_high_water import read_high_water

        floor = read_high_water()
        seq = 1 if floor is None else floor.approval_seq + 1
        policy = _load_policy()
        return run_request(operator=operator, approval_id=f"console-{run_id}", seq=seq,
                           valid_for=policy.max_lease_seconds, units=None,
                           out_path=str(out_path), stderr=sys.stderr)

    def activation_install(self, payload: Path, signature: Path, sha256: str) -> int:
        from .activation_cli import run_install

        return run_install(payload_path=str(payload), signature_path=str(signature),
                           confirm_sha256=sha256, replace=True, recover=None,
                           source=sys.stdin, out=sys.stderr, console=True)

    def evidence_digest(self) -> Optional[str]:
        from .lite_trust_ops import production_evidence_digest

        return production_evidence_digest()

    def trust_enroll(self) -> int:
        from .lite_trust_ops import run_enroll

        # The console's confirmation of the stage stands for the typed word.
        return run_enroll(confirm=lambda lines: True)


# -- files --------------------------------------------------------------------------------


def _write(path: Path, data: bytes, mode: int, gid: Optional[int] = None) -> None:
    temporary = path.with_name("." + path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        if gid is not None:
            os.chown(temporary, -1, gid)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _sha256(path: Path) -> Optional[str]:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _offer(node: Node, purpose: str, source: Path) -> dict:
    """A copy of the payload for the operator's download, and what it is."""
    data = source.read_bytes()
    # The output leaf is setgid azops: the copy is group azops without a chown.
    _write(node.output_dir / PAYLOAD_FILES[purpose], data, 0o640)
    return {"purpose": purpose, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def _withdraw(node: Node, purpose: str) -> None:
    """The payload copy is not needed once its signature has been used."""
    try:
        os.unlink(node.output_dir / PAYLOAD_FILES[purpose])
    except FileNotFoundError:
        pass


def _archive(node: Node, run_id: str) -> Path:
    return node.commissioning_dir / f"archive-{run_id}"


def _move_into(names, source: Path, target: Path) -> list[str]:
    moved = []
    for name in names:
        if (source / name).exists() or (source / name).is_symlink():
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.replace(source / name, target / name)
            moved.append(name)
    return moved


def _ceiling(previous: Path) -> str:
    """The M.I.O. ceiling the previous proposal carried, or CORE."""
    try:
        value = json.loads((previous / "commissioning-proposal.json").read_text("utf-8"))
    except (OSError, ValueError):
        return "CORE"
    profile = value.get("mio_profile") if isinstance(value, dict) else None
    return profile if profile in ("CORE", "LITE", "FULL") else "CORE"


# -- the steps ----------------------------------------------------------------------------


def _signature_in(node: Node, request: Request, payload: Path, target: Path) -> Optional[str]:
    """Place the pasted signature for `payload`; a code if it cannot be placed."""
    if _sha256(payload) != request["payload_sha256"]:
        return "refused"  # not the payload the operator signed
    _write(target, bytes.fromhex(request["signature"]), 0o600)
    return None


def step_draft(node: Node, request: Request, operator: str) -> dict:
    archive = _archive(node, request["run_id"])
    previous = archive / "previous"
    if not previous.exists():
        _move_into(RETAINED, node.commissioning_dir, previous)
        if node.mio_profile_signature.exists():
            (previous / "mio-profile").mkdir(mode=0o700, parents=True, exist_ok=True)
            os.replace(node.mio_profile_signature,
                       previous / "mio-profile" / node.mio_profile_signature.name)
        previous.mkdir(mode=0o700, parents=True, exist_ok=True)
    else:
        # A retry within the run: what an earlier attempt left is kept, not reused.
        attempts = len([p for p in archive.iterdir() if p.name.startswith("attempt-")])
        _move_into(RETAINED, node.commissioning_dir, archive / f"attempt-{attempts + 1}")
    roles = commissioning_roles(request["roles"], node.wireless)
    _write(node.commissioning_dir / "console-roles.json",
           json.dumps({"schema": "azazel-console-roles/v1", "roles": roles},
                      sort_keys=True).encode("utf-8"), 0o600)
    if node.commission(roles, operator) != 0:
        return {"code": "refused"}
    return {"code": "done", "awaiting": _offer(
        node, "commissioning", node.commissioning_dir / "commissioning-draft.json")}


def step_proposal(node: Node, request: Request, operator: str) -> dict:
    signature = node.commissioning_dir / "commissioning-draft.sig"
    code = _signature_in(node, request, node.commissioning_dir / "commissioning-draft.json",
                         signature)
    if code:
        return {"code": code}
    if node.commission_review(operator) != 0:
        signature.unlink(missing_ok=True)
        return {"code": "signature_refused"}
    _withdraw(node, "commissioning")
    ceiling = _ceiling(_archive(node, request["run_id"]) / "previous")
    if node.proposal_export(operator, ceiling) != 0:
        return {"code": "failed"}
    return {"code": "done", "awaiting": _offer(
        node, "commissioning-proposal", node.commissioning_dir / "commissioning-proposal.json")}


def step_activation(node: Node, request: Request, operator: str) -> dict:
    if request["mode"] == "full":
        signature = node.commissioning_dir / "commissioning-proposal.sig"
        code = _signature_in(node, request,
                             node.commissioning_dir / "commissioning-proposal.json", signature)
        if code:
            return {"code": code}
        if node.proposal_review(operator) != 0:
            signature.unlink(missing_ok=True)
            return {"code": "signature_refused"}
        _withdraw(node, "commissioning-proposal")
    if node.generation_publish() != 0:
        return {"code": "failed"}
    target = node.output_dir / PAYLOAD_FILES["activation"]
    target.unlink(missing_ok=True)  # an earlier attempt's request, in tmpfs
    if node.activation_request(operator, request["run_id"], target) != 0:
        return {"code": "refused"}
    os.chmod(target, 0o640)
    data = target.read_bytes()
    return {"code": "done", "awaiting": {"purpose": "activation",
                                          "sha256": hashlib.sha256(data).hexdigest(),
                                          "size": len(data)}}


def step_install(node: Node, request: Request, operator: str) -> dict:
    payload = node.output_dir / PAYLOAD_FILES["activation"]
    signature = node.output_dir / "activation.sig"
    code = _signature_in(node, request, payload, signature)
    if code:
        return {"code": code}
    try:
        result = node.activation_install(payload, signature, request["payload_sha256"])
    finally:
        signature.unlink(missing_ok=True)
    if result == 0:
        _withdraw(node, "activation")
        return {"code": "done"}
    # 1: nothing changed (a refused signature, floor or context); 2: inspect.
    return {"code": "refused" if result == 1 else "failed"}


def step_knowledge(node: Node, request: Request, operator: str) -> dict:
    previous = _archive(node, request["run_id"]) / "previous" / "lite-enrollment.json"
    try:
        document = json.loads(previous.read_text("utf-8"))
    except (OSError, ValueError):
        return {"code": "refused"}  # no earlier request to enroll again
    digest = node.evidence_digest()
    if not isinstance(document, dict) or type(digest) is not str or not digest.startswith("sha256:"):
        return {"code": "refused"}
    document["commissioning_digest"] = digest
    if node.lite_trust.is_dir() and any(node.lite_trust.iterdir()):
        keep = node.lite_trust_archive_parent / f"lite-trust.previous-{request['run_id']}"
        keep.mkdir(mode=0o700, exist_ok=True)
        for child in sorted(node.lite_trust.iterdir()):
            os.replace(child, keep / child.name)
    _write(node.commissioning_dir / "lite-enrollment.json",
           json.dumps(document, sort_keys=True, indent=1).encode("utf-8"), 0o640,
           node.azcommission_gid())
    return {"code": "done" if node.trust_enroll() == 0 else "failed"}


def step_abandon(node: Node, request: Request, operator: str) -> dict:
    for purpose in PAYLOAD_FILES:
        _withdraw(node, purpose)
    archive = _archive(node, request["run_id"])
    previous = archive / "previous"
    if not previous.is_dir():
        return {"code": "done"}  # nothing was moved aside (a renewal)
    count = len([p for p in archive.iterdir() if p.name.startswith("abandoned-")])
    _move_into(RETAINED, node.commissioning_dir, archive / f"abandoned-{count + 1}")
    restored = previous / "mio-profile" / node.mio_profile_signature.name
    if restored.exists():
        os.replace(restored, node.mio_profile_signature)
    _move_into(RETAINED, previous, node.commissioning_dir)
    return {"code": "done"}


STEP_FUNCTIONS = {"draft": step_draft, "proposal": step_proposal,
                  "activation": step_activation, "install": step_install,
                  "knowledge": step_knowledge, "abandon": step_abandon}


def run_step(node: Node, request: Request) -> dict:
    """The result document for one checked request. Never raises."""
    base = {"schema": RESULT_SCHEMA, "run_id": request["run_id"], "token": request["token"],
            "step": request["step"], "awaiting": None}
    try:
        operator = node.operator()
        if operator is None:
            return {**base, "code": "refused"}
        answer = STEP_FUNCTIONS[request["step"]](node, request, operator)
    except Exception:  # noqa: BLE001 - recorded as a fixed code
        answer = {"code": "failed"}
    code = answer.get("code")
    return {**base, "code": code if code in RESULT_CODES else "failed",
            "awaiting": answer.get("awaiting") if code == "done" else None}


def main(argv=None, *, node: Optional[Node] = None, request_path: str = REQUEST_FILE,
         owner_uid: Optional[int] = None) -> int:
    """Exit 0 when the step is done, 1 when it answered otherwise, 2 when refused.

    `node`, `request_path` and `owner_uid` are for tests; the program the
    unit runs takes none of them.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or args[0] not in STEPS:
        print("az-recommission-step: refused: argv", file=sys.stderr)
        return 2
    step = args[0]
    if os.geteuid() != 0 and node is None:
        print("az-recommission-step: refused: not root", file=sys.stderr)
        return 2
    node = node if node is not None else Node()
    try:
        owner = owner_uid if owner_uid is not None else pwd.getpwnam("azops").pw_uid
        request = read_request(request_path, owner, step)
    except (HelperRefused, KeyError) as error:
        print(f"az-recommission-step: refused: {error}", file=sys.stderr)
        ids = getattr(error, "ids", None)
        if ids is not None:
            # az-opsd's own request, refused: answer so the console need not
            # wait for its limit. Nothing was run.
            try:
                _write(node.output_dir / Path(result_file(step)).name, json.dumps({
                    "schema": RESULT_SCHEMA, "run_id": ids[0], "token": ids[1],
                    "step": step, "code": "refused", "awaiting": None},
                    sort_keys=True).encode("utf-8"), 0o640)
            except OSError:
                pass
        return 2
    previous_umask = os.umask(0o077)
    lock = os.open(node.output_dir / ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(lock)
        print("az-recommission-step: refused: another step is running", file=sys.stderr)
        return 2
    try:
        result = run_step(node, request)
        _write(node.output_dir / Path(result_file(step)).name,
               json.dumps(result, sort_keys=True).encode("utf-8"), 0o640)
    finally:
        os.close(lock)
        os.umask(previous_umask)
    print(f"az-recommission-step: {step}: {result['code']}", file=sys.stderr)
    return 0 if result["code"] == "done" else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
