#!/usr/bin/env python3
"""Prototype: M.I.O. advice for one incident, with an on-device model (ADR-0022).

ADR-0022 (proposed). A tool, not part of the `azazel_nexus` package: the
package may not reach the network (`tests/unit/test_boundary_static.py`), and
this prototype does not change that rule.

M.I.O. is the only gateway to a model (owner decision, 2026-12-10). This tool
never writes a prompt of its own. It builds an M.I.O. situation frame from the
deterministic fields of one incident, hands the verified Knowledge Lite rows
to M.I.O. as Knowledge Lite advisories, and calls
`azazel_mio.AssistantCore(model=transport).explain(...)`. M.I.O. compiles the
prompts, validates every model answer and falls back to its own deterministic
guidance. This tool owns only what M.I.O. leaves to the product: which route
may carry a model call (`ModelRoute`), the transport and its authorization,
and rendering M.I.O.'s output in Japanese for the operator.

Advice only. It decides nothing, enforces nothing, writes to no Edge path and
is no fallback authority. Model text is untrusted: bounded, stripped of
control characters, never executed, never parsed for commands, and labelled
unverified. A post-check flags every port number and IP address in the
rendered text that the incident input does not contain.

Routes: `local` (default) is Ollama on loopback with a fixed model allowlist;
`external` is an interface only and refuses (`external_route_not_authorized`)
without sending anything; `none` uses no model. The route comes from a
root-owned file (DEFAULT_ROUTE_CONFIG). The only address contacted is Ollama
on loopback. Loopback alone does not keep data on the host: an Ollama cloud
model forwards the prompt off it, so only locally installed models from
ALLOWED_MODELS are used and blocking Ollama's own egress is an operating
condition (ADR-0022, Decision 6).

Needs the pinned `azazel-mio` (pyproject extra `mio`), e.g. the Nexus venv's
python.
"""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import re
import signal
import stat
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

# Runnable from a plain checkout, like the other tools: `python3 tools/mio_advise.py`.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from azazel_nexus.handoff import _IPV4, _IPV6
from azazel_nexus.incident_explain import RECENT_BYTES, read_recent_incidents
from azazel_nexus.lite_import import TECHNIQUE_ID, lookup_context_reading
from azazel_nexus.runtime_paths import incident_recent_path

try:
    from azazel_mio import AssistantCore, KnowledgeLiteAdvisory, MioModelUnavailable, MioSituationFrame
    from azazel_mio.playbook import compiled_model_response_schema
except ImportError:  # reported as `refused: mio_unavailable` by main()
    AssistantCore = None

SCHEMA = "azazel-field-console/mio-advice/v2"
WARM_SCHEMA = "azazel-field-console/mio-warm/v1"
ROUTE_SCHEMA = "azazel-field-console/mio-route/v1"
LABEL_MODEL = "AI 助言（M.I.O. 経由・端末内モデル・未検証）"
LABEL_NONE = "決定論の案内（M.I.O.・モデルなし）"
DEMO_LABEL_MODEL = "AI 助言（デモ入力・M.I.O. 経由・端末内モデル・未検証）"
DEMO_LABEL_NONE = "決定論の案内（デモ入力・M.I.O.・モデルなし）"


class ModelRoute(str, Enum):
    """Which path may carry M.I.O.'s model calls. Not an authority level."""

    LOCAL = "local"
    EXTERNAL = "external"
    NONE = "none"


#: Root-owned; absent means `local`. Anything unreadable, malformed or not
#: root-owned means no model (`route_config_refused`), never a wider route.
DEFAULT_ROUTE_CONFIG = Path("/etc/azazel/field-console/mio-route.json")
ROUTE_CONFIG_BYTES = 4096

DEFAULT_ENDPOINT = "http://127.0.0.1:11434"
#: Tried in order; the next one only when the first is not installed locally.
#: qwen3.5:0.8b is left out: on one hand run it invented controls and claimed
#: traffic had been refused (ADR-0022, Pilot observation).
DEFAULT_MODELS = ("qwen3.5:2b", "qwen3:1.7b")
#: The only names sent to Ollama, deny by default.
ALLOWED_MODELS = frozenset(DEFAULT_MODELS)
_REMOTE_TAG_WORDS = frozenset({"cloud", "remote"})
_DIGEST = re.compile(r"[0-9a-f]{64}")
#: The tasks M.I.O.'s bounded loop may ask for, and at most this many calls per incident.
MIO_TASKS = frozenset({"generate_hypotheses", "update_hypotheses", "identify_evidence_gaps", "recommend"})
MAX_MODEL_CALLS = 4
#: Per model call. A 2B model on the pilot CPU answered a short prompt in
#: about 31 s; an M.I.O. task asks for structured output and more tokens.
TIMEOUT_S = 600.0
INVENTORY_TIMEOUT_S = 10.0
MAX_RESPONSE_BYTES = 256 * 1024
NUM_PREDICT = 1536
NUM_CTX = 6144
#: Keep the model loaded between incidents, so only the first call pays the load.
KEEP_ALIVE = "30m"
INCIDENT_ID = re.compile(r"inc-[0-9a-f]{16}")
#: A technique id named in free text (the deterministic guidance's facts and
#: checks), not part of a longer token.
TECHNIQUE_IN_TEXT = re.compile(r"(?<![0-9A-Za-z])T[0-9]{4}(?:\.[0-9]{3})?(?![0-9A-Za-z.])")
MAX_LOOKUP = 8
DEFAULT_KNOWLEDGE_ROOT = Path("/var/lib/azazel/knowledge")
DEFAULT_TRUST_ROOT = Path("/var/lib/azazel/lite-trust")
#: The local alias for "this incident's Edge alert" inside the frame. The
#: recent row carries no evidence id; M.I.O. needs one to cite.
INCIDENT_REF = "ev:alert:1"

DEFAULT_WRITE_DIR = Path("/var/lib/azazel/field-console/advice")
DEFAULT_STATE_FILE = Path("/var/lib/azazel/field-console/mio-advise-state/seen.json")
WATCH_STATE_SCHEMA = "azazel-field-console/mio-advise-watch-state/v1"
WATCH_SEEN_MAX = 256
#: A demo input (--incident-file). Never read from the operator leaf, never
#: written next to real advice.
DEMO_SCHEMA = "azazel-nexus/mio-advise-demo/v1"
DEMO_OBSERVATION = {"protocol": frozenset({"tcp", "udp"}), "tcp_flags": frozenset({"SYN", "none"}),
                    "source": frozenset({"protected-LAN client", "upstream (WAN) host"}),
                    "destination": frozenset({"gateway protected address", "gateway upstream address"})}
MAX_FLAGS = 16
MAX_ITEM_CHARS = 360
MAX_TEXT_CHARS = 6000

#: M.I.O.'s fixed markers, for the operator in Japanese.
MARKERS_JA = {
    "MODEL_NOT_AVAILABLE": "モデルを使っていません（MODEL_NOT_AVAILABLE）",
    "KNOWLEDGE_CONTEXT_REJECTED": "Knowledge の参照を M.I.O. が退けました",
    "KNOWLEDGE_CONTEXT_EXPIRED": "Knowledge の参照が期限切れです",
}
ROUTE_JA = {"local": "端末内モデル", "external": "外部（無効）", "none": "モデルなし"}


class AdviceRefused(Exception):
    """A fixed code; the CLI prints it and nothing else from the cause."""


class TransportRefused(Exception):
    """A fixed code: the route or transport would not carry a model call."""


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- route selection -------------------------------------------------------

def root_owned(info: os.stat_result) -> bool:
    """A regular file owned by root and writable by nobody else."""
    return (stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH))


def read_route_config(path: Path = DEFAULT_ROUTE_CONFIG, *, owner_ok=root_owned) -> dict:
    """The route the operator configured.

    File: `{"schema": "azazel-field-console/mio-route/v1", "route":
    "local"|"external"|"none"}` with an optional `"models"`: a non-empty list
    of distinct names from ALLOWED_MODELS, in the order to try. Absent:
    `local` with DEFAULT_MODELS. Anything else (a link, not root-owned, too
    large, malformed, an unknown key) fails closed: no model.
    """
    choice = {"requested": ModelRoute.LOCAL.value, "models": DEFAULT_MODELS,
              "config": "default", "refusal": None}
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return choice
    except OSError:
        return {**choice, "requested": None, "config": "refused", "refusal": "route_config_refused"}
    try:
        with os.fdopen(fd, "rb") as handle:
            if not owner_ok(os.fstat(handle.fileno())):
                raise ValueError
            raw = handle.read(ROUTE_CONFIG_BYTES + 1)
        value = json.loads(raw.decode("utf-8"))
        if (len(raw) > ROUTE_CONFIG_BYTES or type(value) is not dict
                or not {"schema", "route"} <= set(value) <= {"schema", "route", "models"}
                or value["schema"] != ROUTE_SCHEMA
                or value["route"] not in {r.value for r in ModelRoute}):
            raise ValueError
        models = value.get("models", list(DEFAULT_MODELS))
        if (type(models) is not list or not models or len(set(models)) != len(models)
                or any(m not in ALLOWED_MODELS for m in models)):
            raise ValueError
    except (OSError, ValueError, RecursionError):
        return {**choice, "requested": None, "config": "refused", "refusal": "route_config_refused"}
    return {**choice, "requested": value["route"], "models": tuple(models), "config": "file"}


def loopback_endpoint(endpoint: str) -> str:
    """The base URL, if it is plain http to a loopback IP literal; else refused.

    A host name (even `localhost`) is refused: resolution is not trusted to
    stay on loopback.
    """
    parts = urllib.parse.urlsplit(endpoint)
    if parts.scheme != "http" or parts.username or parts.password or parts.query or parts.fragment:
        raise AdviceRefused("endpoint_refused")
    try:
        host = ipaddress.ip_address(parts.hostname or "")
        port = parts.port
    except ValueError:
        raise AdviceRefused("endpoint_refused") from None
    if not host.is_loopback or parts.path not in ("", "/"):
        raise AdviceRefused("endpoint_refused")
    netloc = f"[{host}]" if host.version == 6 else str(host)
    return f"http://{netloc}:{port or 11434}"


def check_model(model: str) -> str:
    """One of ALLOWED_MODELS; any other name is refused, deny by default: a
    cloud model, or a local alias of one, would send the prompt off the host."""
    if model not in ALLOWED_MODELS:
        raise AdviceRefused("model_refused")
    return model


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # never follow off loopback
        return None


def default_opener():
    # An empty ProxyHandler: an http_proxy in the environment must not carry
    # this request (or the incident data) off the host.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _call(endpoint: str, path: str, body=None, *, opener=None, timeout=TIMEOUT_S) -> dict:
    """One Ollama API call on loopback; the reply as a JSON object.
    Raises TransportRefused with a fixed code."""
    if path not in {"/api/tags", "/api/chat", "/api/generate"} or (path == "/api/tags") != (body is None):
        raise TransportRefused("api_path_refused")
    data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
    request = urllib.request.Request(loopback_endpoint(endpoint) + path, data=data,
                                     headers={"Content-Type": "application/json"} if data else {},
                                     method="GET" if body is None else "POST")
    try:
        with (opener or default_opener()).open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        raise TransportRefused("model_not_found" if error.code == 404 else "ollama_http_error") from None
    except TimeoutError:
        # Before OSError: with `stream: false` a slow model sends nothing until
        # it is done, so a timeout means busy, not down.
        raise TransportRefused("ollama_timeout") from None
    except urllib.error.URLError as error:
        timed_out = isinstance(error.reason, TimeoutError)
        raise TransportRefused("ollama_timeout" if timed_out else "ollama_unavailable") from None
    except OSError:
        raise TransportRefused("ollama_unavailable") from None
    except http.client.HTTPException:
        raise TransportRefused("ollama_reply_refused") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise TransportRefused("ollama_reply_too_large")
    try:
        value = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
        if type(value) is not dict:
            raise TypeError
    except (ValueError, TypeError, RecursionError):
        raise TransportRefused("ollama_reply_refused") from None
    return value


def _reject_constant(value):
    raise ValueError("non_standard_json_constant")


def prompt_fits(prompt: str) -> bool:
    """A token estimate (one per three ASCII characters, one per other
    character; an estimate, not the model's tokenizer) plus the answer must fit
    NUM_CTX; otherwise Ollama would cut the prompt's start, which holds
    M.I.O.'s trusted control section."""
    other = sum(1 for c in prompt if ord(c) > 127)
    return (len(prompt) - other) // 3 + 1 + other + NUM_PREDICT <= NUM_CTX


class LocalOllamaTransport:
    """M.I.O.'s StructuredTransport on the `local` route: Ollama on loopback.

    Modelled on Azazel-MIO's `tools/real_model_smoke.py`. On construction it
    picks the first name in `models` that the local inventory lists as a local
    model (no remote host, a size, a sha256 digest); a name with a cloud or
    remote word, or outside ALLOWED_MODELS, is never asked for. Each call
    sends M.I.O.'s compiled prompt unchanged, with M.I.O.'s own response
    schema as Ollama's `format`, and checks the model's digest before and after.
    Failures raise `MioModelUnavailable` with a fixed word; the first reason
    is kept in `failure_code`. No prompt, reply or provider text is kept.
    """

    def __init__(self, models=DEFAULT_MODELS, *, endpoint=DEFAULT_ENDPOINT, opener=None,
                 timeout=TIMEOUT_S):
        self.endpoint = loopback_endpoint(endpoint)
        self.opener, self.timeout = opener, timeout
        self.calls: list = []
        self.failure_code = None
        self.last_model = None
        self.model_digest = None
        inventory = self._inventory()
        for model in models:
            check_model(model)
            if set(re.split(r"[-._:]", model.lower())) & _REMOTE_TAG_WORDS:
                continue
            digest = self._local_digest(inventory, model)
            if digest is not None:
                self.last_model, self.model_digest = model, digest
                return
        raise TransportRefused("model_not_installed_locally")

    def _inventory(self) -> list:
        models = _call(self.endpoint, "/api/tags", opener=self.opener,
                       timeout=INVENTORY_TIMEOUT_S).get("models")
        if type(models) is not list:
            raise TransportRefused("local_model_inventory_invalid")
        return models

    @staticmethod
    def _local_digest(inventory: list, model: str):
        matches = [m for m in inventory if type(m) is dict and m.get("name") == model]
        if len(matches) != 1:
            return None
        item = matches[0]
        if item.get("remote_model") or item.get("remote_host"):
            return None
        if type(item.get("size")) is not int or item["size"] <= 0:
            return None
        digest = item.get("digest")
        return digest if type(digest) is str and _DIGEST.fullmatch(digest) else None

    def _fail(self, code: str):
        if self.failure_code is None:
            self.failure_code = code
        return MioModelUnavailable(code)

    def _same_model(self) -> bool:
        return self._local_digest(self._inventory(), self.last_model) == self.model_digest

    def __call__(self, task: str, prompt: str) -> dict:
        if task not in MIO_TASKS or len(self.calls) >= MAX_MODEL_CALLS:
            raise self._fail("task_refused") from None
        started = time.monotonic()
        try:
            schema = compiled_model_response_schema(task, prompt)
            if not prompt_fits(prompt):
                raise TransportRefused("prompt_too_long")
            if not self._same_model():
                raise TransportRefused("model_artifact_changed")
            self.calls.append({"task": task})
            data = _call(self.endpoint, "/api/chat", {
                "model": self.last_model, "messages": [{"role": "user", "content": prompt}],
                "format": schema, "stream": False, "think": False, "keep_alive": KEEP_ALIVE,
                "options": {"temperature": 0, "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT},
            }, opener=self.opener, timeout=self.timeout)
            if data.get("model") != self.last_model:
                raise TransportRefused("model_identity_mismatch")
            if data.get("done_reason") != "stop":
                raise TransportRefused("reply_incomplete")
            message = data.get("message")
            content = message.get("content") if type(message) is dict else None
            if type(content) is not str or not content:
                raise TransportRefused("content_missing")
            result = json.loads(content, parse_constant=_reject_constant)
            if type(result) is not dict:
                raise TransportRefused("reply_not_object")
            if not self._same_model():
                raise TransportRefused("model_artifact_changed")
        except TransportRefused as refused:
            raise self._fail(str(refused)) from None
        except AdviceRefused:
            raise self._fail("endpoint_refused") from None
        except (ValueError, RecursionError):
            raise self._fail("reply_refused") from None
        self.calls[-1]["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return result

    def warm(self) -> None:
        """Load the model with an empty prompt (Ollama's way to load without
        generating) and keep it for KEEP_ALIVE. Sends no incident data."""
        _call(self.endpoint, "/api/generate", {"model": self.last_model, "prompt": "", "stream": False,
                                               "keep_alive": KEEP_ALIVE, "options": {"num_ctx": NUM_CTX}},
              opener=self.opener, timeout=self.timeout)


class ExternalTransport:
    """The `external` route: an interface only, disabled.

    Azazel-MIO's README leaves model use to the product and allows an external
    model only with all of: the owner's explicit permission; a classification
    of the information that would leave the host; an authorized destination;
    minimisation of what is sent. In Nexus it also needs an accepted ADR, and
    AGENTS.md (ADR-0014) forbids an inference egress path today. None of these
    exists, so constructing it refuses and nothing is sent.
    """

    last_model = None

    def __init__(self, *args, **kwargs):
        raise TransportRefused("external_route_not_authorized")

    def __call__(self, task: str, prompt: str):  # pragma: no cover - never constructed
        raise MioModelUnavailable("external_route_not_authorized")


def route_models(choice: dict, models=None) -> tuple:
    """`--model` may only narrow the route file's list, never widen it."""
    allowed = choice["models"]
    chosen = tuple(m for m in (models or allowed) if m in allowed)
    if not chosen:
        raise TransportRefused("model_not_in_route")
    return chosen


def open_transport(choice: dict, *, endpoint=DEFAULT_ENDPOINT, models=None, opener=None):
    """(transport or None, refusal code or None) for the configured route."""
    requested = choice["requested"]
    if requested is None:
        return None, choice["refusal"]
    if requested == ModelRoute.NONE.value:
        return None, None
    try:
        if requested == ModelRoute.EXTERNAL.value:
            return ExternalTransport(), None
        return LocalOllamaTransport(route_models(choice, models), endpoint=endpoint, opener=opener), None
    except TransportRefused as refused:
        return None, str(refused)


# --- incident input --------------------------------------------------------

def read_recent(path: Path) -> list:
    """The rows of the recent-incidents snapshot, newest first, checked by its own strict reader."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(RECENT_BYTES + 1)
    except OSError:
        raise AdviceRefused("recent_unavailable") from None
    recent = read_recent_incidents(raw)
    if recent is None:
        raise AdviceRefused("recent_refused")
    return recent["incidents"]


def read_incident(path: Path, incident: str = "latest") -> dict:
    """One row of the recent-incidents snapshot."""
    if incident != "latest" and not INCIDENT_ID.fullmatch(incident):
        raise AdviceRefused("incident_id_refused")
    rows = read_recent(path)
    if incident != "latest":
        rows = [r for r in rows if r["incident_id"] == incident]
    if not rows:
        raise AdviceRefused("incident_not_found")
    return rows[0]


def read_demo(path: Path) -> tuple[dict, dict]:
    """A demo input: one recent-incidents/v1 row plus a fixed-vocabulary
    observation (the only place a port number can come from). Closed shape;
    the free `note` is for the person reading the file and is never sent."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(RECENT_BYTES + 1)
        value = json.loads(raw.decode("utf-8"))
    except OSError:
        raise AdviceRefused("demo_unavailable") from None
    except (ValueError, RecursionError):
        raise AdviceRefused("demo_refused") from None
    if (len(raw) > RECENT_BYTES or type(value) is not dict
            or set(value) != {"schema", "demo", "note", "observation", "recent"}
            or value["schema"] != DEMO_SCHEMA or value["demo"] is not True
            or type(value["note"]) is not str):
        raise AdviceRefused("demo_refused")
    observation = value["observation"]
    if (type(observation) is not dict or set(observation) != set(DEMO_OBSERVATION) | {"dst_port"}
            or any(observation[k] not in allowed for k, allowed in DEMO_OBSERVATION.items())
            or type(observation["dst_port"]) is not int or not 0 < observation["dst_port"] < 65536):
        raise AdviceRefused("demo_refused")
    recent = read_recent_incidents(json.dumps(value["recent"]).encode())
    if recent is None or len(recent["incidents"]) != 1:
        raise AdviceRefused("demo_refused")
    return recent["incidents"][0], dict(observation)


def technique_ids_of(row: dict) -> list:
    """Technique ids the incident names: its own list, the explanation's
    citations and fast knowledge, and any id written in the deterministic
    guidance text. Each once, at most MAX_LOOKUP."""
    explanation = row.get("explanation", {})
    fast = explanation.get("fast_assistance")
    ids = list(row["technique_ids"])
    if isinstance(fast, dict):
        ids += [k.get("technique_id") for k in fast.get("knowledge", []) if isinstance(k, dict)]
    ids += [r.get("technique_id") for r in explanation.get("knowledge_refs", []) if isinstance(r, dict)]
    ids += TECHNIQUE_IN_TEXT.findall(json.dumps(explanation.get("guidance", {}), ensure_ascii=False))
    out = []
    for t in ids:
        if isinstance(t, str) and TECHNIQUE_ID.fullmatch(t) and t not in out:
            out.append(t)
    return out[:MAX_LOOKUP]


def read_lite_advisories(ids, *, root: Path, trust_root: Path, query_as_of: str) -> tuple[tuple, str]:
    """Knowledge Lite rows as M.I.O. Knowledge Lite advisories, read-only.

    The bundle is verified against the commissioned trust on this read
    (`lookup_context_reading`), and the rows are projected the way the entry
    service's fast assessment projects them. Returns (advisories, state); any
    failure is a fixed state word and no advisory, never an exception.
    """
    ids = tuple(ids)
    if not ids:
        return (), "no_context"
    try:
        reading = lookup_context_reading(root=root, trust_root=trust_root, technique_ids=ids,
                                         query_as_of=query_as_of)
    except Exception:  # noqa: BLE001 - a fixed word, never library text
        return (), "knowledge_unavailable"
    advisories, seen = [], set()
    for ref in reading.refs:
        if ref.technique_id in seen or len(advisories) >= 8:
            continue
        seen.add(ref.technique_id)
        advisories.append(KnowledgeLiteAdvisory(
            technique_id=ref.technique_id, name=ref.name, summary=ref.summary,
            claim_id=ref.claim_id, bundle_digest=ref.bundle_digest, freshness=ref.freshness,
            generation=str(ref.generation), as_of=ref.as_of, citation=ref.claim_id,
            source_citation=ref.citation, trust_check=ref.trust_check, revocation_status="clear"))
    return tuple(advisories), reading.reason_code


EDGE_INCIDENTS_SCHEMA = "azazel-field-console/edge-incidents/v1"
EDGE_KIND_TEXT = {
    "ssh_brute_force": "repeated new SSH connections from one upstream source (SSH brute force)",
    "scan_then_ssh": "an upstream source scanned many ports of the gateway and then reached SSH",
    "scan_then_web": "an upstream source scanned many ports of the gateway and then reached the web port",
    "port_scan": "an upstream source scanned many ports of the gateway",
}
EDGE_RESULTS = {"applied", "refused_protected", "cooldown", "no_disruptive_action", "planned_not_applied", "unknown"}


def read_edge_incidents(path: Path) -> list:
    """(row, edge) pairs from the upstream snapshot (tools/edge_decoy/edge_incidents.py),
    newest first. Each row passes the same strict recent-incidents reader; the
    edge part is closed vocabulary and integers, anything else refuses the row."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(RECENT_BYTES * 4 + 1)
        value = json.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError, RecursionError):
        raise AdviceRefused("edge_incidents_refused") from None
    if type(value) is not dict or value.get("schema") != EDGE_INCIDENTS_SCHEMA:
        raise AdviceRefused("edge_incidents_refused")
    out = []
    for item in value.get("incidents") or []:
        if type(item) is not dict:
            continue
        recent = read_recent_incidents(json.dumps(
            {"schema": "azazel-nexus/recent-incidents/v1", "written_at": value.get("written_at", 0),
             "incidents": [item.get("row")]}).encode())
        edge = item.get("edge")
        if recent is None or type(edge) is not dict or edge.get("kind") not in EDGE_KIND_TEXT:
            continue
        clean_edge = {"kind": edge["kind"],
                      "result": edge.get("result") if edge.get("result") in EDGE_RESULTS else "unknown"}
        for key in ("redirects_applied", "original_port", "decoy_port", "lease_s", "decoy_contacts",
                    "decoy_login_attempts", "decoy_web_requests"):
            v = edge.get(key)
            clean_edge[key] = v if type(v) is int and 0 <= v < 1_000_000 else None
        out.append((recent["incidents"][0], clean_edge))
    return out


def edge_facts(edge: dict) -> list:
    """Closed-vocabulary facts from Edge's own record and the decoy's counts."""
    facts = [f"upstream alert: {EDGE_KIND_TEXT[edge['kind']]}"]
    if edge["result"] == "applied":
        facts.append(
            f"Edge carried out its decision (Edge's own record, result=applied): new connections from that "
            f"source to port {edge['original_port']} are redirected to the decoy on port {edge['decoy_port']}"
            + (f", for a lease of {edge['lease_s']} s that Edge removes itself" if edge["lease_s"] else "")
            + f"; redirects applied so far: {edge['redirects_applied']}")
        facts.append("the decoy runs without a network of its own and its replies are slowed; "
                     "it refuses every login and records only usernames and password lengths")
    elif edge["result"] == "cooldown":
        facts.append("Edge did not redirect again: the same flow used up its cumulative redirect time "
                     "and Edge holds it in a cooldown (Edge's own safety gate)")
    elif edge["result"] == "refused_protected":
        facts.append("Edge refused to redirect: the source is in a protected management flow")
    else:
        facts.append(f"Edge did not redirect (result={edge['result']})")
    contacts = edge["decoy_contacts"] or 0
    facts.append(f"decoy contacts from that source after the redirect: {contacts}; "
                 f"SSH login attempts refused by the decoy: {edge['decoy_login_attempts'] or 0}; "
                 f"web requests to the decoy: {edge['decoy_web_requests'] or 0}")
    if contacts:
        facts.append("HONEYPOT_INTERACTION_OBSERVED")
    return facts


def build_frame(row: dict, observation=None, *, now: str, edge=None):
    """The M.I.O. situation frame (v2) for one incident: closed-vocabulary
    fields only. No address, no evidence digest, no free text from the event,
    the explanation or the guidance. `observation` exists only for a demo input."""
    ident = row["incident_id"]
    trace_id = f"mio-{ident[4:]}-1"
    techniques = ",".join(row["technique_ids"]) or "none"
    facts = edge_facts(edge) if edge is not None else []
    facts += [
        f"Edge would {row['edge_would']} (Edge's own decision"
        + ("" if edge is not None else "; Nexus does not know whether it was carried out") + ")",
        f"Edge policy_reason: {row['policy_reason']}",
        f"incident state: {row['state']}; event count: {row['count']}; most severe: {row['most_severe']}",
        f"techniques named by the incident: {techniques}",
    ]
    if observation is not None:
        facts.append(
            f"demo observation (not a real event): {observation['protocol']} {observation['tcp_flags']} "
            f"from {observation['source']} to {observation['destination']}, "
            f"destination port {observation['dst_port']}")
    summary = (f"Edge incident {ident}: Edge would {row['edge_would']}; "
               f"policy_reason={row['policy_reason']}; techniques={techniques}")
    return MioSituationFrame.build(
        frame_id=f"{trace_id}:frame", trace_id=trace_id, created_at=now,
        mission="Advise the operator on one Azazel-Edge incident; advice only, no operational authority",
        current_defensive_state=("REDIRECT" if edge is not None and edge["result"] == "applied" else "OBSERVE"),
        threat_level="UNKNOWN",
        known_facts=tuple(facts),
        unknowns=(("Whether the source returns after the lease ends",) if edge is not None
                  else ("Whether Edge carried out its decision",))
                 + ("Source and destination addresses are not available to this advice",),
        evidence_refs=(INCIDENT_REF,),
        provenance={"known_facts": ("caller",) if observation is not None else
                    (("evidence_plane", "decision_audit", "deception") if edge is not None else ("evidence_plane",)),
                    "evidence_refs": ("evidence_plane",), "unknowns": ("frame_builder",)},
        soc_summary=summary)


# --- M.I.O. call -----------------------------------------------------------

def run_mio(frame, *, transport, advisories, attempted: bool, now: str) -> tuple[dict, dict]:
    """(assistance, outcome). With a transport M.I.O. may use the model; if it
    ends without model output, M.I.O.'s no-model path gives the result, which
    marks MODEL_NOT_AVAILABLE."""
    kwargs = {"now": now, "knowledge_lite_advisories": advisories, "knowledge_attempted": attempted}
    attempt = None
    if transport is not None:
        assistance = AssistantCore(model=transport).explain(frame, **kwargs).to_dict()
        if assistance["generation_method"] == "model":
            return assistance, {"route_used": ModelRoute.LOCAL.value, "model_attempt": None}
        diagnostic = assistance.get("validation_diagnostic") or {}
        attempt = {"state": assistance["state"],
                   "reason": getattr(transport, "failure_code", None) or assistance["state"],
                   "validation": {k: clean(diagnostic.get(k), 64) for k in ("stage", "rejection_class")}
                   if diagnostic else None}
    assistance = AssistantCore(model=None).explain(frame, **kwargs).to_dict()
    return assistance, {"route_used": ModelRoute.NONE.value, "model_attempt": attempt}


def clean(text, limit: int = MAX_ITEM_CHARS) -> str:
    """Untrusted text -> one display line: no control characters, bounded."""
    if not isinstance(text, str):
        return ""
    text = unicodedata.normalize("NFKC", text[:limit * 2])
    text = "".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in text)
    return " ".join(text.split())[:limit]


def project(assistance: dict) -> dict:
    """The parts of M.I.O.'s Assistance the operator sees.

    The pinned azazel-mio publishes model hypotheses (each with its missing
    evidence), its unknowns and its next checks; it keeps the model's
    evidence-gap and recommendation prose inside the loop. So evidence gaps
    are the hypotheses' missing evidence plus M.I.O.'s unknowns, and
    recommendations are M.I.O.'s next checks.
    """
    hypotheses, gaps = [], []
    for h in assistance.get("hypotheses", [])[:4]:
        item = {"statement": clean(h.get("statement")),
                "alternative": clean(h.get("hypothesis_alternative_id") or h.get("kind"), 64),
                "status": clean(h.get("status") or "", 24),
                "verification": clean(h.get("verification"), 48),
                "missing_evidence": [clean(m, 160) for m in h.get("missing_evidence", [])[:8]]}
        hypotheses.append(item)
        gaps += item["missing_evidence"]
    gaps += [clean(u, 160) for u in assistance.get("unknowns", []) if u != "MODEL_NOT_AVAILABLE"]
    gaps = [g for i, g in enumerate(gaps) if g and g not in gaps[:i]][:12]
    recommendations = [clean(c) for c in assistance.get("next_checks", [])[:6]]
    handoff = assistance.get("handoff") or {}
    playbook = (handoff.get("playbook") or {}).get("playbook_id")
    return {"hypotheses": hypotheses, "evidence_gaps": gaps,
            "recommendations": [r for r in recommendations if r],
            "playbook": playbook if isinstance(playbook, str)
            and re.fullmatch(r"[a-z0-9-]{1,64}-v[0-9]+", playbook) else None}


# --- value check -----------------------------------------------------------

#: Port numbers as text writes them: "port 18080", "ポート 18080",
#: "18080番ポート", "18080/tcp", "tcp/18080", "192.0.2.1:18080", "[::1]:18080".
_PORT_FORMS = (
    re.compile(r"(?i)(?<![a-z])ports?\s*(?:number|no\.?)?\s*[:=#]?\s*(\d{1,6})(?!\d)"),
    re.compile(r"ポート(?:番号)?\s*[:=は]?\s*(\d{1,6})(?!\d)"),
    re.compile(r"(?<![\d.])(\d{1,6})\s*番?ポート"),
    re.compile(r"(?i)(?<![\d.])(\d{1,6})\s*/\s*(?:tcp|udp)(?![a-z])"),
    re.compile(r"(?i)(?<![a-z])(?:tcp|udp)\s*/\s*(\d{1,6})(?!\d)"),
    re.compile(r"(?<![0-9A-Za-z.])(?:\d{1,3}\.){3}\d{1,3}:(\d{1,6})(?!\d)"),
    re.compile(r"\]:(\d{1,6})(?!\d)"),
)


def values_in(text: str) -> list:
    """(kind, value) for every IP address and port number written in `text`,
    in canonical form, in order of first appearance."""
    text = unicodedata.normalize("NFKC", text)
    found = []
    for pattern in (_IPV4, _IPV6):
        for match in pattern.finditer(text):
            try:
                found.append((match.start(), "address", str(ipaddress.ip_address(match.group(0)))))
            except ValueError:
                continue
    for pattern in _PORT_FORMS:
        found += [(m.start(1), "port", str(int(m.group(1)))) for m in pattern.finditer(text)]
    out = []
    for _, kind, value in sorted(found):
        if (kind, value) not in out:
            out.append((kind, value))
    return out


def allowed_values(data) -> set:
    """Every address and port the incident input carries: written in its text,
    or a `*port` field. A real recent row carries none (its reader allows no
    address and no digit in free text), so any such value is flagged."""
    allowed = set()
    if isinstance(data, dict):
        for key, value in data.items():
            if key.endswith("port") and type(value) is int:
                allowed.add(("port", str(value)))
            allowed |= allowed_values(value)
    elif isinstance(data, list):
        for value in data:
            allowed |= allowed_values(value)
    elif isinstance(data, str):
        allowed.update(values_in(data))
    return allowed


def check_values(text: str, data) -> list:
    """Flags, never fixes: each port or address in `text` that the incident
    input does not contain."""
    allowed = allowed_values(data)
    return [{"kind": kind, "value": value, "reason": "not_in_incident_input"}
            for kind, value in values_in(text) if (kind, value) not in allowed][:MAX_FLAGS]


# --- the record ------------------------------------------------------------

def label_of(route_used: str, demo: bool) -> str:
    if route_used == ModelRoute.LOCAL.value:
        return DEMO_LABEL_MODEL if demo else LABEL_MODEL
    return DEMO_LABEL_NONE if demo else LABEL_NONE


def render_body(record: dict) -> str:
    """M.I.O.'s output for the operator. Headings are Japanese; M.I.O.'s own
    sentences stay as M.I.O. wrote them (English)."""
    lines = []
    if record["hypotheses"]:
        lines.append("仮説（M.I.O.・未検証）:")
        lines += [f"- [{h['alternative']}] {h['statement']}" for h in record["hypotheses"]]
    if record["evidence_gaps"]:
        lines.append("足りない証拠・不明な点:")
        lines += [f"- {MARKERS_JA.get(g, g)}" for g in record["evidence_gaps"]]
    if record["recommendations"]:
        lines.append("M.I.O. が勧める確認:")
        lines += [f"- {r}" for r in record["recommendations"]]
    return "\n".join(lines)[:MAX_TEXT_CHARS]


def advise(row: dict, *, choice: dict, transport=None, refusal=None, advisories=(),
           knowledge_state="not_read", attempted=False, observation=None, edge=None,
           clock=time.monotonic, now=now_utc) -> dict:
    """The field-console record for one incident, through M.I.O."""
    demo = observation is not None
    created = now()
    started = clock()
    frame = build_frame(row, observation, now=created, edge=edge)
    assistance, outcome = run_mio(frame, transport=transport, advisories=advisories,
                                  attempted=attempted, now=created)
    shown = project(assistance)
    route_used = outcome["route_used"]
    attempt = outcome["model_attempt"]
    fallback = None
    if route_used == ModelRoute.NONE.value:
        fallback = (attempt or {}).get("reason") or refusal or (
            "route_none" if choice["requested"] == ModelRoute.NONE.value else None)
    record = {
        "schema": SCHEMA, "label": label_of(route_used, demo),
        "input": "demo" if demo else ("edge_upstream" if edge is not None else "recent"), "authority": "none",
        "incident_id": row["incident_id"], "edge_would": row["edge_would"],
        "created_at": created,
        "route": {"requested": choice["requested"], "used": route_used,
                  "config": choice["config"], "refusal": refusal},
        "model": transport.last_model if route_used == ModelRoute.LOCAL.value else None,
        "model_tried": getattr(transport, "last_model", None),
        "mio_outcome": {"state": assistance["state"],
                        "generation_method": assistance["generation_method"],
                        "model_not_available": "MODEL_NOT_AVAILABLE" in assistance.get("unknowns", []),
                        "fallback_reason": fallback, "model_attempt": attempt,
                        "knowledge": assistance["dependency_outcome"]["knowledge"],
                        "playbook": shown["playbook"], "trace_id": assistance["trace_id"]},
        "state": "advice" if route_used == ModelRoute.LOCAL.value else "deterministic",
        "hypotheses": shown["hypotheses"], "evidence_gaps": shown["evidence_gaps"],
        "recommendations": shown["recommendations"],
        "grounded_techniques": [a.technique_id for a in advisories],
        "knowledge": [{"technique_id": a.technique_id, "name": clean(a.name, 80), "summary": clean(a.summary, 200),
                       "citation": clean(a.source_citation, 160), "freshness": clean(a.freshness, 24),
                       "as_of": clean(a.as_of, 32)} for a in advisories][:8],
        "edge": edge,
        "known_facts": list(frame.known_facts)[:10],
        "knowledge_state": knowledge_state,
    }
    record["advice_text"] = render_body(record)
    record["unverified_values"] = check_values(record["advice_text"], frame.to_dict())
    record["duration_ms"] = int((clock() - started) * 1000)
    return record


def warm(*, choice: dict, endpoint=DEFAULT_ENDPOINT, models=None, opener=None,
         clock=time.monotonic, now=now_utc) -> dict:
    """Load the first available local model; sends no incident data. Only on the local route."""
    record = {"schema": WARM_SCHEMA, "route": choice["requested"], "model": None,
              "state": "unavailable", "reason": None, "keep_alive": KEEP_ALIVE}
    started = clock()
    if choice["requested"] != ModelRoute.LOCAL.value:
        record["reason"] = choice["refusal"] or "route_not_local"
    else:
        try:
            transport = LocalOllamaTransport(route_models(choice, models), endpoint=endpoint, opener=opener)
            record["model"] = transport.last_model
            transport.warm()
            record["state"] = "loaded"
        except TransportRefused as refused:
            record["reason"] = str(refused)
    record["duration_ms"] = int((clock() - started) * 1000)
    record["generated_at"] = now()
    return record


# --- output files ----------------------------------------------------------

def check_output(path: Path) -> None:
    """Before any model call: the target must not exist and its directory must."""
    if os.path.lexists(path) or not path.parent.is_dir():
        raise AdviceRefused("output_write_failed")


def write_new(path: Path, record: dict, mode: int = 0o600) -> None:
    """Write through a temp file in the same directory and link it into place:
    the link fails if the target appeared meanwhile, and no partial file is
    ever left at the target."""
    fd, temp = tempfile.mkstemp(prefix=".mio-advice-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(record, handle, ensure_ascii=False, indent=1)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temp, path)
    finally:
        os.unlink(temp)


def ensure_dir(path: Path, mode: int = 0o755) -> Path:
    """The directory, made with `mode` if missing; refused unless it is a real,
    writable directory."""
    try:
        if not path.is_dir():
            os.makedirs(path, mode=mode, exist_ok=True)
            os.chmod(path, mode)
    except OSError:
        raise AdviceRefused("write_dir_unusable") from None
    if path.is_symlink() or not path.is_dir() or not os.access(path, os.W_OK | os.X_OK):
        raise AdviceRefused("write_dir_unusable")
    return path


def console_dir(write_dir: Path, demo: bool) -> Path:
    """Demo records go to their own subdirectory, never next to real advice."""
    return write_dir / "demo" if demo else write_dir


def write_console(write_dir: Path, record: dict) -> Path:
    """`<UTC timestamp>-<incident id>.json`, mode 0644, written atomically and never overwritten."""
    demo = record["input"] == "demo"
    target = ensure_dir(console_dir(write_dir, demo))
    stamp = record["created_at"].replace("-", "").replace(":", "")
    name = f"{stamp}-{'demo-' if demo else ''}{record['incident_id']}"
    # The no-model guidance and the model's advice on one incident can start
    # in the same second: the second one gets a suffix, never overwrites.
    path = target / f"{name}.json"
    if os.path.lexists(path):
        path = target / f"{name}-{record['state']}.json"
    write_new(path, record, 0o644)
    return path


def load_seen(path: Path) -> list:
    """The incident ids --watch has already advised on; none if the file is absent."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(64 * 1024 + 1)
    except FileNotFoundError:
        return []
    except OSError:
        raise AdviceRefused("state_unusable") from None
    try:
        value = json.loads(raw.decode("utf-8"))
        if (len(raw) > 64 * 1024 or type(value) is not dict or set(value) != {"schema", "seen"}
                or value["schema"] != WATCH_STATE_SCHEMA or type(value["seen"]) is not list
                or not all(type(i) is str and INCIDENT_ID.fullmatch(i) for i in value["seen"])):
            raise ValueError
    except (ValueError, RecursionError):
        raise AdviceRefused("state_refused") from None
    return value["seen"][-WATCH_SEEN_MAX:]


def save_seen(path: Path, seen: list) -> None:
    """Replace the state file atomically (temp file and rename), mode 0600."""
    try:
        ensure_dir(path.parent, 0o700)
        fd, temp = tempfile.mkstemp(prefix=".mio-advise-state-", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({"schema": WATCH_STATE_SCHEMA, "seen": seen[-WATCH_SEEN_MAX:]}, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, path)
        except BaseException:
            os.unlink(temp)
            raise
    except OSError:
        raise AdviceRefused("state_unusable") from None


def render_text(record: dict) -> str:
    route = record["route"]
    head = (f"[{record['label']}] {record['incident_id']} Edge の判定: Edge would {record['edge_would']}。"
            "これは助言であり判定ではありません。Nexus と M.I.O. は何も実行しません。")
    if route["used"] == ModelRoute.LOCAL.value:
        line = f"経路: {ROUTE_JA['local']}（{record['model']}）"
    else:
        requested = ROUTE_JA.get(route["requested"], "設定を読めません")
        reason = record["mio_outcome"]["fallback_reason"]
        line = f"経路: モデルなし（設定: {requested}{'、理由: ' + reason if reason else ''}）"
    outcome = record["mio_outcome"]
    lines = [head, line, f"M.I.O.: {outcome['state']}・{outcome['generation_method']}", record["advice_text"]]
    if record["unverified_values"]:
        names = {"port": "ポート", "address": "アドレス"}
        values = "、".join(f"{names[v['kind']]} {v['value']}" for v in record["unverified_values"])
        lines.append(f"注意: 入力にない値があります（確かめてください）: {values}")
    grounded = "、".join(record["grounded_techniques"]) or "なし"
    lines.append(f"Knowledge Lite: {record['knowledge_state']}（M.I.O. に渡した技術: {grounded}）")
    return "\n".join(lines) + "\n"


def parser():
    parser = argparse.ArgumentParser(
        prog="mio_advise.py",
        description="Prototype (ADR-0022): M.I.O. advice for one incident; the model, if any, is "
                    "reached only through M.I.O. Advice only; decides and enforces nothing.")
    parser.add_argument("--incident", default="latest", help="inc-<16 hex> or `latest`")
    parser.add_argument("--recent", type=Path, default=None,
                        help="recent-incidents snapshot (default: the operator leaf)")
    parser.add_argument("--incident-file", type=Path, default=None,
                        help="a demo input (" + DEMO_SCHEMA + ") instead of the snapshot; "
                             "the output is labelled as demo")
    parser.add_argument("--route-config", type=Path, default=DEFAULT_ROUTE_CONFIG,
                        help="root-owned route file (absent: local)")
    parser.add_argument("--no-model", action="store_true",
                        help="use no model whatever the route file says (narrows, never widens)")
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="Ollama base URL, loopback IP only")
    parser.add_argument("--model", action="append", default=None,
                        help="local model to try (repeatable, in order), one of: "
                             + ", ".join(sorted(ALLOWED_MODELS)) + "; default: the route file's list")
    parser.add_argument("--knowledge-root", type=Path, default=DEFAULT_KNOWLEDGE_ROOT,
                        help="installed Knowledge Lite store, read only")
    parser.add_argument("--lite-trust-root", type=Path, default=DEFAULT_TRUST_ROOT,
                        help="commissioned Knowledge Lite trust, read only")
    parser.add_argument("--no-knowledge", action="store_true", help="do not read Knowledge Lite")
    parser.add_argument("--text", action="store_true", help="print for a person instead of JSON")
    parser.add_argument("--output", type=Path, default=None,
                        help="also write the JSON record to this new file (never overwritten)")
    parser.add_argument("--write-dir", type=Path, nargs="?", const=DEFAULT_WRITE_DIR, default=None,
                        help="also write the field-console record into this directory "
                             f"(without a value: {DEFAULT_WRITE_DIR}; demo input: its demo/ subdirectory)")
    parser.add_argument("--show-frame", action="store_true",
                        help="print the M.I.O. frame and Knowledge Lite advisories; call nothing")
    parser.add_argument("--warm", action="store_true",
                        help=f"load the local model with an empty prompt (kept {KEEP_ALIVE}) and exit")
    parser.add_argument("--watch", action="store_true",
                        help="poll the snapshot and advise each new incident id once")
    parser.add_argument("--interval", type=float, default=15.0, help="--watch poll seconds (at least 5)")
    parser.add_argument("--edge-incidents", type=Path, default=None,
                        help="--watch: also advise on the upstream attacks in this snapshot "
                             "(tools/edge_decoy/edge_incidents.py)")
    parser.add_argument("--state-file", type=Path, default=DEFAULT_STATE_FILE,
                        help="--watch: incident ids already advised on")
    return parser


def _stop(signum, frame):
    raise KeyboardInterrupt


def main(argv=None, *, out=None, err=None, root=None, opener=None, sleep=time.sleep,
         cycles=None, owner_ok=root_owned) -> int:
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    args = parser().parse_args(argv)
    if AssistantCore is None:
        err.write("refused: mio_unavailable\n")
        return 2

    def route():
        choice = read_route_config(args.route_config, owner_ok=owner_ok)
        if args.no_model and choice["requested"] is not None:
            choice = {**choice, "requested": ModelRoute.NONE.value, "config": "cli_no_model"}
        return choice

    def knowledge(row):
        if args.no_knowledge:
            return (), "not_read", False
        advisories, state = read_lite_advisories(
            technique_ids_of(row), root=args.knowledge_root, trust_root=args.lite_trust_root,
            query_as_of=now_utc())
        return advisories, state, True

    def run(row, observation, edge=None, no_model=False):
        choice = route()
        if no_model and choice["requested"] is not None:
            choice = {**choice, "requested": ModelRoute.NONE.value, "config": "cli_no_model"}
        transport, refusal = open_transport(choice, endpoint=endpoint, models=models, opener=opener)
        advisories, state, attempted = knowledge(row)
        return advise(row, choice=choice, transport=transport, refusal=refusal, advisories=advisories,
                      knowledge_state=state, attempted=attempted, observation=observation, edge=edge)

    try:
        endpoint = loopback_endpoint(args.endpoint)
        models = tuple(check_model(m) for m in args.model) if args.model else None
        if args.warm:
            record = warm(choice=route(), endpoint=endpoint, models=models, opener=opener)
            out.write(json.dumps(record, ensure_ascii=False, indent=1) + "\n")
            return 0 if record["state"] == "loaded" else 3
        if args.watch:
            if args.incident_file is not None or args.output is not None or args.interval < 5:
                raise AdviceRefused("watch_refused")
            return watch(args, run, root=root, err=err, sleep=sleep, cycles=cycles)
        if args.incident_file is not None:
            row, observation = read_demo(args.incident_file)
        else:
            row = read_incident(args.recent or incident_recent_path(root), args.incident)
            observation = None
        if args.show_frame:
            advisories, state, _ = knowledge(row)
            frame = build_frame(row, observation, now=now_utc())
            out.write(json.dumps({"frame": frame.to_dict(), "knowledge_state": state,
                                  "knowledge_lite_advisories": [a.technique_id for a in advisories]},
                                 ensure_ascii=False, indent=1) + "\n")
            return 0
        if args.output is not None:
            check_output(args.output)
        if args.write_dir is not None:
            ensure_dir(console_dir(args.write_dir, observation is not None))
        record = run(row, observation)
    except AdviceRefused as refused:
        err.write(f"refused: {refused}\n")
        return 2
    code = 0 if record["route"]["used"] == record["route"]["requested"] else 3
    if args.output is not None:
        try:
            write_new(args.output, record)
        except OSError:
            # The record is still printed below: the model call is not lost.
            err.write("refused: output_write_failed\n")
            code = 2
    if args.write_dir is not None:
        try:
            write_console(args.write_dir, record)
        except (AdviceRefused, OSError):
            err.write("refused: write_dir_unusable\n")
            code = 2
    out.write(render_text(record) if args.text else
              json.dumps(record, ensure_ascii=False, indent=1) + "\n")
    return code


def _write_one(write_dir: Path, record: dict, err) -> None:
    try:
        path = write_console(write_dir, record)
        err.write(f"watch: {record['state']} {record['route']['used']} {path.name}\n")
    except (AdviceRefused, OSError):
        err.write(f"watch: write_dir_unusable {record['incident_id']}\n")


def watch(args, run, *, root=None, err, sleep=time.sleep, cycles=None) -> int:
    """Poll the snapshot every `args.interval` seconds and advise each incident
    id not advised before, oldest first; remember it in the state file whether
    or not a model answered, so no incident is sent to a model twice."""
    write_dir = args.write_dir or DEFAULT_WRITE_DIR
    recent_path = args.recent or incident_recent_path(root)
    ensure_dir(write_dir)
    seen = load_seen(args.state_file)
    previous = signal.signal(signal.SIGTERM, _stop)
    done = 0
    try:
        while True:
            if getattr(args, "edge_incidents", None):
                # Upstream attacks: M.I.O.'s no-model guidance at once, then
                # the model's advice when it finishes (the newer file wins).
                try:
                    edge_rows = read_edge_incidents(args.edge_incidents)
                except AdviceRefused as refused:
                    err.write(f"watch: {refused}\n")
                    edge_rows = []
                fresh = [(r, e) for r, e in reversed(edge_rows) if r["incident_id"] not in seen]
                for row, edge in fresh:
                    seen = (seen + [row["incident_id"]])[-WATCH_SEEN_MAX:]
                    save_seen(args.state_file, seen)
                    try:
                        _write_one(write_dir, run(row, None, edge, True), err)
                    except Exception as exc:  # noqa: BLE001 - one bad row never stops the watcher
                        err.write(f"watch: edge_row_failed {type(exc).__name__}\n")
                # The model takes minutes on the node's CPU: only the newest
                # fresh incident gets it, so a burst never builds a queue.
                for row, edge in fresh[-1:]:
                    try:
                        record = run(row, None, edge)
                    except Exception as exc:  # noqa: BLE001
                        err.write(f"watch: edge_row_failed {type(exc).__name__}\n")
                        continue
                    if record["route"]["used"] == ModelRoute.LOCAL.value:
                        _write_one(write_dir, record, err)
            try:
                rows = read_recent(recent_path)
            except AdviceRefused as refused:
                err.write(f"watch: {refused}\n")
                rows = []
            for row in reversed(rows):  # oldest first
                if row["incident_id"] in seen:
                    continue
                record = run(row, None)
                try:
                    path = write_console(write_dir, record)
                    err.write(f"watch: {record['state']} {record['route']['used']} {path.name}\n")
                except (AdviceRefused, OSError):
                    err.write(f"watch: write_dir_unusable {row['incident_id']}\n")
                seen = (seen + [row["incident_id"]])[-WATCH_SEEN_MAX:]
                save_seen(args.state_file, seen)
            done += 1
            if cycles is not None and done >= cycles:
                return 0
            sleep(args.interval)
    except KeyboardInterrupt:
        return 0
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    raise SystemExit(main())
