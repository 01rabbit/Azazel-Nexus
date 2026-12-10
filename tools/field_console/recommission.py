"""One-button re-commissioning on the node itself (prototype, owner decision 2026-12-10).

The field user presses one button; this runner does what the operator used to
type from a workstation: check, archive generation N, preflight with the roles
the field console wrote, commission and sign, request and sign the activation,
two reboots, Knowledge Lite trust under the new digest, and a verdict.

    /opt/azazel-nexus/venv/bin/python -I recommission.py run      (the unit)
    /opt/azazel-nexus/venv/bin/python -I recommission.py status   (JSON)

**The owner's signing seed lives on this node** (root 0600, outside the product
tree), so the node can approve itself. The owner chose that on 2026-12-10 for
the field prototype: the decision is the field's, with no off-site approval.
It removes what the off-host signature protected (a compromised node cannot
re-approve itself). The product package still has no signer; this file is not
part of it and must not move into it without an ADR.

State survives reboots in RUN_DIR/state.json; the unit runs again on boot while
the state says ``pending``. Signing uses OpenSSL (Ed25519) so no Python
dependency is added; the signature is verified with the product's own verifier
against the enrolled public key before it is handed to the node.
"""

from __future__ import annotations

import hashlib
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

RUN_DIR = Path("/var/lib/azazel/field-console/recommission")
STATE = RUN_DIR / "state.json"
LOG = RUN_DIR / "run.log"
SEQ_FILE = RUN_DIR / "approval-seq"
APPROVAL_FILE = RUN_DIR / "approval.json"
CONF = Path("/etc/azazel/field-console")
SEED = CONF / "owner.seed"
OWNER_PUB = CONF / "owner.pub"
KL_TEMPLATE = CONF / "lite-enrollment.template.json"
ROLES_FILE = CONF / "network-roles.json"
CM = Path("/etc/azazel/commissioning")
ACT = Path("/root/azn-activation")
EVIDENCE = Path("/var/lib/azazel/evidence")
LITE_TRUST = Path("/var/lib/azazel/lite-trust")
PY = "/opt/azazel-nexus/venv/bin/python"
UNIT = "azazel-field-recommission.service"
OPERATOR = "owner"
HOST_ID = "pilot-01"
APPROVAL_VALID_FOR = 259200
SIGN_TMP = Path("/run/azazel-field-recommission")
DER_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

#: (name, Japanese label shown in the UI, error code)
STEPS_FULL = [
    ("check", "事前の確認", "E-CHECK"),
    ("archive", "前の記録を退避", "E-ARCHIVE"),
    ("preflight", "機器と経路の確認", "E-PREFLIGHT"),
    ("commission", "新しい構成の記録と署名", "E-COMMISSION"),
    ("activation", "守りの承認", "E-ACTIVATION"),
    ("reboot_a", "再起動 1/2（承認を読み込む）", "E-REBOOT-1"),
    ("reboot_b", "再起動 2/2（守りを起動する）", "E-REBOOT-2"),
    ("knowledge", "知識（Knowledge Lite）の再登録", "E-KNOWLEDGE"),
    ("verify", "最終確認", "E-VERIFY"),
]
STEPS_RENEW = [s for s in STEPS_FULL if s[0] in ("check", "activation", "reboot_a", "reboot_b", "verify")]
MODES = {"full": STEPS_FULL, "renew": STEPS_RENEW}
VERIFY_UNITS = ["azazel-auditd-loop", "azazel-edge-gateway", "azazel-edge-intaked",
                "azazel-incident-explaind", "azazel-knowledge-lited", "azazel-mio-entryd",
                "azazel-gateway-observation-watch", "azazel-debian-gateway",
                "azazel-debian-gateway-ap"]


class StepFailed(Exception):
    """A step stopped; the message is shown to the field user as is (Japanese)."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# -- state ---------------------------------------------------------------------

def read_state() -> Optional[dict]:
    try:
        value = json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def write_state(state: dict) -> None:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    state["updated_at"] = now_iso()
    fd, tmp = tempfile.mkstemp(dir=RUN_DIR, prefix=".state-")
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(state, stream, ensure_ascii=False, indent=1)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATE)


def new_state(mode: str) -> dict:
    return {
        "schema": "azazel-field-console/recommission/v1",
        "mode": mode,
        "status": "pending",
        "started_at": now_iso(),
        "steps": [{"name": n, "label": l, "code": c, "status": "todo", "at": None}
                  for n, l, c in MODES[mode]],
        "error": None,
        "result": None,
    }


def log(line: str) -> None:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as stream:
        stream.write(f"{now_iso()} {line.rstrip()}\n")


# -- running commands ------------------------------------------------------------

def run(cmd: list[str], *, check: bool = True, timeout: int = 900) -> str:
    log("$ " + " ".join(cmd))
    proc = subprocess.run(cmd, cwd="/", capture_output=True, text=True, timeout=timeout)
    out = (proc.stdout or "") + (proc.stderr or "")
    for line in out.splitlines()[-40:]:
        log("  " + line)
    if check and proc.returncode != 0:
        raise StepFailed(f"コマンドが失敗しました（終了コード {proc.returncode}）: {Path(cmd[0]).name} {' '.join(cmd[1:3])}")
    return out


def drive(rules: list[dict], cmd: list[str], timeout: int = 900) -> str:
    """Answer one interactive Nexus command through a pty, prompt by prompt.

    A rule answer may be ``CAPTURE:<regex>`` (a value printed earlier in the
    exchange) or ``CHOICE:a|b`` (the first preferred choice the prompt offers).
    An unknown prompt stops the command: nothing is ever answered by guess.
    """
    log("$ (対話) " + " ".join(cmd))
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir("/")
        os.execv(cmd[0], cmd)
    buf, whole, deadline = "", "", time.monotonic() + timeout
    unknown = False
    while True:
        r, _, _ = select.select([fd], [], [], 120)
        if not r or time.monotonic() > deadline:
            log("[drive] timeout")
            os.kill(pid, 9)
            break
        try:
            data = os.read(fd, 4096).decode("utf-8", "replace")
        except OSError:
            break
        if not data:
            break
        buf += data
        whole += data
        tail = buf.rstrip()
        if not tail.endswith(":"):
            continue
        line = tail.splitlines()[-1]
        for rule in rules:
            if re.search(rule["match"], line):
                answer = rule["answer"]
                if answer.startswith("CAPTURE:"):
                    m = re.search(answer[8:], buf)
                    answer = m.group(1) if m else ""
                if answer.startswith("CHOICE:"):
                    opts = re.search(r"\[([^\]]*)\]", line)
                    offered = [o.strip() for o in opts.group(1).split(",")] if opts else []
                    prefs = answer[7:].split("|")
                    answer = next((c for c in prefs if c in offered), prefs[-1])
                os.write(fd, (answer + "\n").encode())
                buf = ""
                break
        else:
            unknown = True
            log("[drive] unknown prompt: " + line[-120:])
            os.kill(pid, 9)
            break
    _, status = os.waitpid(pid, 0)
    rc = os.waitstatus_to_exitcode(status)
    for out_line in whole.splitlines()[-40:]:
        if re.search(r"fingerprint|host:", out_line, re.I):
            continue
        log("  " + out_line.rstrip())
    if unknown:
        raise StepFailed("想定していない質問が出たため止めました。")
    if rc != 0:
        raise StepFailed(f"コマンドが失敗しました（終了コード {rc}）: {' '.join(Path(c).name for c in cmd[:5])}")
    return whole


# -- signing (the owner seed is on this node by the owner's decision) ------------

def _read_seed() -> bytes:
    fd = os.open(SEED, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_mode & 0o077 or info.st_uid != 0:
            raise StepFailed("署名用の鍵ファイルの権限が正しくありません（root だけが読める必要があります）。")
        raw = os.read(fd, 66)
    finally:
        os.close(fd)
    if len(raw) == 32:
        return raw
    text = raw.decode("ascii", "replace").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", text):
        raise StepFailed("署名用の鍵ファイルの形式が正しくありません。")
    return bytes.fromhex(text)


def sign(purpose_name: str, payload_path: Path, sig_path: Path) -> None:
    from azazel_nexus.operator_trust import ApprovalPurpose, approval_message
    from azazel_nexus.signature import parse_public_key, verify_detached

    purpose = {"commissioning": ApprovalPurpose.COMMISSIONING,
               "commissioning-proposal": ApprovalPurpose.COMMISSIONING_PROPOSAL,
               "activation": ApprovalPurpose.ACTIVATION}[purpose_name]
    if not SEED.is_file():
        raise StepFailed("署名用の鍵がこの端末にありません。")
    payload = payload_path.read_bytes()
    expected_public = OWNER_PUB.read_text(encoding="ascii").strip().lower()
    message = approval_message(purpose, payload)
    SIGN_TMP.mkdir(mode=0o700, exist_ok=True)
    os.chmod(SIGN_TMP, 0o700)
    key = SIGN_TMP / "k.der"
    msg = SIGN_TMP / "m.bin"
    sig = SIGN_TMP / "s.bin"
    pub = SIGN_TMP / "p.der"
    try:
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(DER_PREFIX + _read_seed())
        msg.write_bytes(message)
        subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", str(key), "-pubout",
                        "-outform", "DER", "-out", str(pub)], check=True, capture_output=True)
        derived = pub.read_bytes()
        if not derived.startswith(SPKI_PREFIX) or derived[len(SPKI_PREFIX):].hex() != expected_public:
            raise StepFailed("署名用の鍵が登録済みの公開鍵と一致しません。署名しませんでした。")
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", str(key),
                        "-in", str(msg), "-out", str(sig)], check=True, capture_output=True)
        signature = sig.read_bytes()
    except subprocess.CalledProcessError:
        raise StepFailed("署名に失敗しました（OpenSSL）。") from None
    finally:
        for p in (key, msg, sig, pub):
            p.unlink(missing_ok=True)
    try:
        good = verify_detached(public_key=parse_public_key(expected_public), message=message,
                               signature=signature)
    except Exception:  # noqa: BLE001
        good = False
    if not good:
        raise StepFailed("作った署名が検証に通りませんでした。")
    fd = os.open(sig_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(signature)
    log(f"[sign] {purpose_name}: payload sha256 {hashlib.sha256(payload).hexdigest()[:16]}… 署名し検証しました")


# -- roles -> preflight answers -------------------------------------------------

def bus_id(interface: str) -> Optional[str]:
    try:
        return Path(os.path.realpath(f"/sys/class/net/{interface}/device")).name
    except OSError:
        return None


def commissioning_role(device: dict) -> str:
    role, kind = device.get("role"), device.get("kind", "")
    if role == "external":
        return "wan"
    if role == "internal":
        return "protected_ap" if kind.endswith("wifi") else "protected_wired"
    return "skip"


def preflight_rules() -> tuple[list[dict], str]:
    try:
        record = json.loads(ROLES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise StepFailed("ネットワークの割り当ての記録が読めません。先に「経路」画面で割り当てて確定してください。") from None
    rules, wan = [], None
    for dev in record.get("devices", []):
        bus = bus_id(dev.get("interface", ""))
        if not bus or bus == "device":
            continue
        role = commissioning_role(dev)
        if role == "wan":
            wan = dev.get("interface")
        rules.append({"match": re.escape(bus) + ".*role", "answer": role})
    if not wan:
        raise StepFailed("外部（上流）に割り当てた機器がありません。")
    rules += [{"match": "role", "answer": "skip"},
              {"match": "host ID or asset ID", "answer": HOST_ID},
              {"match": "approval ID", "answer": f"owner-{datetime.now(timezone.utc):%Y%m%d}"},
              {"match": "CONFIRM", "answer": "CONFIRM"},
              {"match": "(?i)ceiling|profile|CORE", "answer": "CHOICE:LITE|CORE"},
              {"match": "EXPORT", "answer": "EXPORT"}]
    return rules, wan


# -- steps -------------------------------------------------------------------------

def step_check(state: dict) -> None:
    if subprocess.run(["findmnt", "-n", str(CM)], capture_output=True).returncode != 0:
        raise StepFailed("構成の記録を置く保護領域がマウントされていません。")
    if not (CM / "secrets" / "commissioning.key").is_file():
        raise StepFailed("構成の保護鍵が見つかりません。")
    for path, what in ((SEED, "署名用の鍵"), (OWNER_PUB, "登録済みの公開鍵")):
        if not path.is_file():
            raise StepFailed(f"{what}がこの端末にありません。")
    pending = Path("/var/lib/azazel/field-console/netroles/pending.json")
    if pending.exists():
        raise StepFailed("経路の変更がまだ確定していません。先に「経路」画面で確定してください。")
    if state["mode"] == "full":
        _, wan = preflight_rules()
        oper = Path(f"/sys/class/net/{wan}/operstate")
        if not oper.is_file() or oper.read_text().strip() != "up":
            raise StepFailed("外部（上流）のケーブルがつながっていないか、リンクが上がっていません。")
    for unit in ("azazel-auditd-loop", "azazel-knowledge-lited"):
        log(f"{unit} {subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True).stdout.strip()}")


def step_archive(state: dict) -> None:
    dest = CM / f"archive-{stamp()}"
    dest.mkdir(mode=0o700)
    moved = 0
    for name in ("commissioning-draft.json", "commissioning-draft.sig", "commissioning-proposal.json",
                 "commissioning-proposal.expected.json", "commissioning-proposal.sig", "lite-enrollment.json"):
        src = CM / name
        if src.exists():
            shutil.move(str(src), str(dest / name))
            moved += 1
    mio_sig = Path("/etc/azazel/mio-profile/commissioning-proposal.sig")
    if mio_sig.exists():
        (dest / "mio-profile").mkdir(mode=0o700)
        shutil.move(str(mio_sig), str(dest / "mio-profile" / mio_sig.name))
        moved += 1
    if (CM / "commissioning.json").exists():
        shutil.copy2(CM / "commissioning.json", dest / "commissioning.json")
    lines = []
    for path in sorted(p for p in dest.rglob("*") if p.is_file()):
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(dest)}")
    (dest / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    log(f"退避: {dest}（{moved} 件）")
    state["archive"] = str(dest)


def step_preflight(state: dict) -> None:
    rules, _ = preflight_rules()
    out = drive(rules, ["/opt/azazel-nexus/venv/bin/azazel-nexus", "hil-preflight", "--gateway"])
    if "HIL_PREFLIGHT_READY" not in out:
        raise StepFailed("機器と経路の確認で準備完了になりませんでした。")


def step_commission(state: dict) -> None:
    rules, _ = preflight_rules()
    work = RUN_DIR / "work"
    work.mkdir(mode=0o700, exist_ok=True)
    draft = CM / "commissioning-draft.json"
    drive(rules, [PY, "-I", "-m", "azazel_nexus_runtime.commission_cli", "commission", "--gateway",
                  "--operator", OPERATOR, "--at", now_iso(), "--draft-output", str(draft)])
    sign("commissioning", draft, work / "draft.sig")
    install(work / "draft.sig", CM / "commissioning-draft.sig")
    run([PY, "-I", "-m", "azazel_nexus_runtime.commission_cli", "commission-review", "--operator", OPERATOR])
    drive(rules, [PY, "-I", "-m", "azazel_nexus_runtime.commission_cli", "proposal-export", "--operator", OPERATOR])
    sign("commissioning-proposal", CM / "commissioning-proposal.json", work / "proposal.sig")
    install(work / "proposal.sig", CM / "commissioning-proposal.sig")
    run([PY, "-I", "-m", "azazel_nexus_runtime.commission_cli", "proposal-review", "--operator", OPERATOR,
         "--check-current-hardware"])


def install(src: Path, dest: Path) -> None:
    shutil.copyfile(src, dest)
    os.chmod(dest, 0o600)
    os.chown(dest, 0, 0)
    src.unlink()


def next_seq() -> int:
    try:
        return int(SEQ_FILE.read_text().strip()) + 1
    except (OSError, ValueError):
        raise StepFailed("承認の連番の記録がありません。") from None


def step_activation(state: dict) -> None:
    ACT.mkdir(mode=0o700, exist_ok=True)
    act_rules = [{"match": "Re-enter the generation digest", "answer": "CAPTURE:Generation digest: (sha256:[0-9a-f]{64})"},
                 {"match": "Type PUBLISH", "answer": "PUBLISH"},
                 {"match": "Type REPLACE", "answer": "REPLACE"}]
    drive(act_rules, [PY, "-I", "-m", "azazel_nexus_runtime.activation_cli", "generation-publish"])
    request = ACT / "request.json"
    seq = next_seq()
    for attempt in range(4):
        request.unlink(missing_ok=True)
        run([PY, "-I", "-m", "azazel_nexus_runtime.activation_cli", "request", "--operator", OPERATOR,
             "--approval-id", f"fl-{seq}", "--seq", str(seq), "--valid-for", str(APPROVAL_VALID_FOR),
             "--out", str(request)])
        sign("activation", request, ACT / "approval.sig")
        digest = hashlib.sha256(request.read_bytes()).hexdigest()
        try:
            drive(act_rules, [PY, "-I", "-m", "azazel_nexus_runtime.activation_cli", "install", "--replace",
                              "--payload", str(request), "--signature", str(ACT / "approval.sig"),
                              "--confirm-sha256", digest])
        except StepFailed:
            if "high-water" in LOG.read_text(encoding="utf-8")[-4000:] and attempt < 3:
                log(f"連番 {seq} は使用済みでした。{seq + 1} で作り直します。")
                seq += 1
                continue
            raise
        break
    SEQ_FILE.write_text(f"{seq}\n")
    state["approval"] = record_approval(request)
    if subprocess.run(["systemctl", "is-enabled", "azazel-activated.service"], capture_output=True).returncode != 0:
        raise StepFailed("起動時の承認処理が有効になっていません。")


def activated_completed() -> Optional[str]:
    out = subprocess.run(["journalctl", "-b", "-u", "azazel-activated", "--no-pager", "-o", "cat"],
                         capture_output=True, text=True).stdout
    m = re.findall(r"granted=\d+, withheld=\d+", out)
    return m[-1] if m and "completed" in out else None


def wait_activated(limit: int = 900) -> str:
    end = time.monotonic() + limit
    while time.monotonic() < end:
        done = activated_completed()
        if done:
            return done
        time.sleep(5)
    raise StepFailed("起動時の承認処理が終わりませんでした。")


def step_reboot(state: dict, name: str) -> None:
    """First call: mark and reboot. After the boot: wait for the activation pass."""
    marker = state.setdefault("reboots", {})
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if marker.get(name) and marker[name] != boot:
        result = wait_activated()
        log(f"{name}: {result}")
        state.setdefault("activation_results", {})[name] = result
        return
    if name == "reboot_a":
        log("再起動の前に、今回の起動の承認処理が終わるのを待ちます。")
        wait_activated()
    marker[name] = boot
    raise Rebooting()


class Rebooting(Exception):
    pass


def wait_units(units: list[str], limit: int = 180) -> dict[str, str]:
    """The granted units start just after the activation pass: give them time."""
    end = time.monotonic() + limit
    while True:
        states = {u: subprocess.run(["systemctl", "is-active", u], capture_output=True, text=True).stdout.strip()
                  for u in units}
        if all(v == "active" for v in states.values()) or time.monotonic() > end:
            return states
        time.sleep(5)


def step_knowledge(state: dict) -> None:
    for unit, active in wait_units(["azazel-auditd-loop", "azazel-knowledge-lited"]).items():
        if active != "active":
            raise StepFailed(f"{unit} が動いていません。")
    EVIDENCE.mkdir(mode=0o700, exist_ok=True)
    if LITE_TRUST.is_dir() and any(LITE_TRUST.iterdir()):
        keep = EVIDENCE / f"lite-trust-{stamp()}"
        keep.mkdir(mode=0o700)
        for child in LITE_TRUST.iterdir():
            shutil.move(str(child), str(keep / child.name))
        log(f"以前の信頼の記録を {keep} に保存しました")
    digest = subprocess.run([PY, "-I", "-c", "from azazel_nexus_runtime.lite_trust_ops import "
                             "production_evidence_digest as d; print(d())"],
                            capture_output=True, text=True, cwd="/").stdout.strip()
    if not digest.startswith("sha256:"):
        raise StepFailed("新しい構成の要約値が読めません。")
    template = KL_TEMPLATE.read_text(encoding="utf-8")
    if "<commissioning digest>" not in template:
        raise StepFailed("知識の登録ひな形が正しくありません。")
    target = CM / "lite-enrollment.json"
    target.write_text(template.replace("<commissioning digest>", digest), encoding="utf-8")
    os.chmod(target, 0o640)
    shutil.chown(target, "root", "azcommission")
    drive([{"match": "Confirmation", "answer": "CAPTURE:Type (ENROLL-TRUST-[0-9A-Za-z]+) to continue"}],
          [PY, "-I", "-m", "azazel_nexus_runtime.commission_cli", "trust-enroll"])
    time.sleep(3)


def step_verify(state: dict) -> None:
    units = wait_units(VERIFY_UNITS)
    out = subprocess.run([PY, "-I", "-m", "azazel_nexus.cli", "status", "--json"],
                         capture_output=True, text=True, cwd="/").stdout
    gateway = knowledge = None
    try:
        sections = json.loads(out)["sections"]
        gateway = sections["gateway_observation"].get("status")
        knowledge = sections["knowledge_lite"].get("readiness", {}).get("word")
    except (ValueError, KeyError, TypeError):
        pass
    result = {"activation": activated_completed(), "units": units,
              "gateway_observation": gateway, "knowledge_lite": knowledge}
    state["result"] = result
    log("確認: " + json.dumps(result, ensure_ascii=False))
    down = [u for u, s in units.items() if s != "active"]
    if down:
        raise StepFailed("動いていないサービスがあります: " + "、".join(down))
    if gateway != "ready":
        raise StepFailed(f"ゲートウェイ観測が ready になっていません（{gateway}）。")
    if state["mode"] == "full" and knowledge != "functional":
        raise StepFailed(f"Knowledge Lite が使える状態になっていません（{knowledge}）。")


STEP_FUNCS: dict[str, Callable[[dict], None]] = {
    "check": step_check, "archive": step_archive, "preflight": step_preflight,
    "commission": step_commission, "activation": step_activation,
    "reboot_a": lambda s: step_reboot(s, "reboot_a"), "reboot_b": lambda s: step_reboot(s, "reboot_b"),
    "knowledge": step_knowledge, "verify": step_verify,
}


# -- driver --------------------------------------------------------------------------

def run_steps() -> int:
    state = read_state()
    if not state or state.get("status") != "pending":
        return 0
    previous = os.umask(0o077)
    try:
        return _run_steps(state)
    finally:
        os.umask(previous)


def _run_steps(state: dict) -> int:
    for step in state["steps"]:
        if step["status"] == "done":
            continue
        step["status"] = "running"
        step["at"] = now_iso()
        state["current"] = step["name"]
        write_state(state)
        log(f"== {step['name']}")
        try:
            STEP_FUNCS[step["name"]](state)
        except Rebooting:
            step["status"] = "rebooting"
            write_state(state)
            log("再起動します")
            subprocess.run(["systemctl", "reboot"])
            return 0
        except StepFailed as exc:
            return fail(state, step, str(exc))
        except Exception as exc:  # noqa: BLE001
            return fail(state, step, f"想定外の失敗です（{type(exc).__name__}）。")
        step["status"] = "done"
        step["at"] = now_iso()
        write_state(state)
    state["status"] = "done"
    state["current"] = None
    state["finished_at"] = now_iso()
    write_state(state)
    log("== 完了")
    return 0


def fail(state: dict, step: dict, message: str) -> int:
    step["status"] = "failed"
    state["status"] = "failed"
    state["error"] = {"code": step["code"], "step": step["name"], "label": step["label"], "message": message}
    write_state(state)
    log(f"!! {step['code']} {message}")
    return 1


PRE_REBOOT = {"check", "archive", "preflight", "commission", "activation"}


def start(mode: str, launch: Callable[[list[str]], object] = subprocess.run) -> dict:
    """Start a run, or retry a failed one. Refused while one is pending."""
    if mode not in MODES:
        raise ValueError("unknown mode")
    current = read_state()
    if current and current.get("status") == "pending":
        raise RuntimeError("組み直しはすでに進んでいます。")
    state = new_state(mode)
    if current and current.get("status") == "failed" and current.get("mode") == mode:
        failed = (current.get("error") or {}).get("step")
        if failed and failed not in PRE_REBOOT:
            state = current
            state["status"] = "pending"
            state["error"] = None
            for step in state["steps"]:
                if step["status"] in ("failed", "running"):
                    step["status"] = "todo"
            state["retried_at"] = now_iso()
    write_state(state)
    log(f"== 開始 ({mode})")
    launch(["systemctl", "start", "--no-block", UNIT])
    return public(state)


def public(state: Optional[dict]) -> Optional[dict]:
    if not state:
        return None
    keep = ("mode", "status", "started_at", "updated_at", "finished_at", "current", "steps", "error",
            "result", "approval")
    return {k: state.get(k) for k in keep}


def log_tail(lines: int = 30) -> list[str]:
    try:
        text = LOG.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out = [l for l in text.splitlines() if not re.search(r"fingerprint|host:|seed", l, re.I)]
    return out[-lines:]


def _mtime(path: Path) -> Optional[float]:
    try:
        return path.stat().st_mtime
    except OSError:
        return None


def record_approval(request: Path) -> dict:
    """Keep the installed approval's id and window where the console can read it
    (the console unit cannot see /root)."""
    value = json.loads(request.read_text(encoding="utf-8"))
    record = {k: value.get(k) for k in ("approval_id", "approval_seq", "granted_at", "expires_at")}
    APPROVAL_FILE.write_text(json.dumps(record) + "\n", encoding="utf-8")
    os.chmod(APPROVAL_FILE, 0o644)
    return record


def approval_expiry() -> Optional[str]:
    try:
        value = json.loads(APPROVAL_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    expires = value.get("expires_at") if isinstance(value, dict) else None
    return expires if isinstance(expires, str) else None


def overview(clock: Callable[[], float] = time.time) -> dict:
    """What the console shows: the run, whether one is needed, and the log tail."""
    roles_at = _mtime(ROLES_FILE)
    commissioned_at = _mtime(CM / "commissioning-proposal.sig")
    expires = approval_expiry()
    left = None
    if expires:
        try:
            left = int(datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp() - clock())
        except ValueError:
            left = None
    return {
        "run": public(read_state()),
        "needed": bool(roles_at and (commissioned_at is None or roles_at > commissioned_at)),
        "roles_changed_at": roles_at,
        "commissioned_at": commissioned_at,
        "approval_expires_at": expires,
        "approval_seconds_left": left,
        "ready": SEED.is_file() and OWNER_PUB.is_file() and SEQ_FILE.is_file(),
        "log": log_tail(),
    }


def main(argv: list[str]) -> int:
    if argv[:1] == ["run"]:
        return run_steps()
    if argv[:1] == ["record-approval"]:
        print(json.dumps(record_approval(ACT / "request.json")))
        return 0
    if argv[:1] == ["status"]:
        print(json.dumps(read_state(), ensure_ascii=False))
        return 0
    print("usage: recommission.py run|status", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
