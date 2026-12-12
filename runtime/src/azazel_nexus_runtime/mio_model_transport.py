"""M.I.O.'s structured transport to a pinned model on loopback (ADR-0030 D4, D5).

The one runtime module allowed to open an internet socket
(`tests/unit/test_runtime_boundary.py`, `EGRESS_EXEMPT`), and only to the
model host on `127.0.0.1`. The unit that runs it, `azazel-mio-advised`, has
`RestrictAddressFamilies=AF_UNIX AF_INET` with `IPAddressDeny=any` and
`IPAddressAllow=localhost`, so the service manager refuses every other
address as well; this module is the half that never asks for one.

M.I.O. is the only gateway to a model (ADR-0022 Decision 0, an owner
decision): `AssistantCore` compiles each prompt and validates each answer.
This module only carries M.I.O.'s compiled prompt to the model and its reply
back, and authorizes the model:

- **Deny by default.** A model is used only when the root-owned pin file
  names it with its exact digest (`read_model_pins`). No file, a file that is
  not root-owned or is a link, a malformed one, or a model outside
  `ALLOWED_MODELS` means no model and M.I.O.'s model-free path.
- **The digest is checked before and after each call**, against the host's
  own inventory, so a replaced model is refused even under the same name. A
  model the host marks remote (an Ollama cloud model) is never used.
- **Loopback only.** `http.client` to the IP literal `127.0.0.1`: no name
  resolution, no proxy (http.client reads no proxy settings) and no redirect
  (http.client follows none).

Failures raise `MioModelUnavailable` with one fixed word from
`mio_advice.FALLBACK_REASONS`; no prompt, reply or host text is kept or
logged. Patterned on the ADR-0022 prototype's transport.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import stat
import time
from pathlib import Path

from azazel_nexus.mio_advice import FALLBACK_REASONS

__all__ = [
    "ALLOWED_MODELS",
    "HOST",
    "MIO_TASKS",
    "PIN_FILE",
    "PINS_SCHEMA",
    "PORT",
    "LoopbackModelTransport",
    "ModelPins",
    "PinsRefused",
    "open_transport",
    "read_model_pins",
]

#: The model host's address: an IP literal, never a name (ADR-0030 D6).
HOST = "127.0.0.1"
PORT = 11434

#: The root-owned pin file (ADR-0030 D4).
PIN_FILE = "/etc/azazel/mio-advice/model-pins.json"
PINS_SCHEMA = "azazel-nexus/mio-model-pins/v1"
PINS_BYTES = 4096

#: ADR-0022's allowlist. `qwen3.5:0.8b` stays out (its pilot observation).
ALLOWED_MODELS = frozenset({"qwen3.5:2b", "qwen3:1.7b"})
_REMOTE_WORDS = frozenset({"cloud", "remote"})
_DIGEST = re.compile(r"[0-9a-f]{64}")

#: M.I.O.'s task names (the pinned azazel-mio's playbook tasks).
MIO_TASKS = frozenset({"generate_hypotheses", "update_hypotheses",
                       "identify_evidence_gaps", "recommend"})
MAX_MODEL_CALLS = 4

TIMEOUT_S = 600.0
INVENTORY_TIMEOUT_S = 10.0
MAX_RESPONSE_BYTES = 256 * 1024
NUM_PREDICT = 1536
NUM_CTX = 6144
KEEP_ALIVE = "30m"


class PinsRefused(Exception):
    """The pin file exists and is not acceptable."""


class ModelPins:
    """The models the pin file allows, in order, each with its digest."""

    def __init__(self, models: tuple[tuple[str, str], ...]):
        self.models = models


def _root_owned(info: os.stat_result) -> bool:
    return info.st_uid == 0 and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def read_model_pins(path: str | Path = PIN_FILE, *, owner_ok=_root_owned) -> ModelPins | None:
    """The pinned models, None when the file is absent, `PinsRefused` otherwise.

    `{"schema": PINS_SCHEMA, "models": [{"name": "qwen3.5:2b", "digest":
    "<64 hex>"}]}`: one to two models from `ALLOWED_MODELS`, each once.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise PinsRefused("model_pins_refused") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not owner_ok(info):
            raise PinsRefused("model_pins_refused")
        raw = os.read(fd, PINS_BYTES + 1)
    finally:
        os.close(fd)
    try:
        if len(raw) > PINS_BYTES:
            raise ValueError
        value = json.loads(raw.decode("utf-8"))
        if type(value) is not dict or set(value) != {"schema", "models"} or value["schema"] != PINS_SCHEMA:
            raise ValueError
        models = value["models"]
        if type(models) is not list or not 1 <= len(models) <= len(ALLOWED_MODELS):
            raise ValueError
        out = []
        for item in models:
            if (type(item) is not dict or set(item) != {"name", "digest"}
                    or item["name"] not in ALLOWED_MODELS
                    or type(item["digest"]) is not str or not _DIGEST.fullmatch(item["digest"])
                    or any(item["name"] == name for name, _ in out)):
                raise ValueError
            out.append((item["name"], item["digest"]))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise PinsRefused("model_pins_refused") from None
    return ModelPins(tuple(out))


def _reject_constant(_value):
    raise ValueError("non_standard_json_constant")


class _Fail(Exception):
    def __init__(self, code: str):
        if code not in FALLBACK_REASONS:
            code = "model_reply_refused"
        self.code = code
        super().__init__(code)


def _call(path: str, body=None, *, timeout: float, connection_factory=None) -> dict:
    """One model host API call on loopback; the reply as a JSON object."""
    if path not in {"/api/tags", "/api/chat"} or (path == "/api/tags") != (body is None):
        raise _Fail("model_reply_refused")
    factory = connection_factory or http.client.HTTPConnection
    data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
    try:
        connection = factory(HOST, PORT, timeout=timeout)
        try:
            connection.request("GET" if body is None else "POST", path, body=data,
                               headers={"Content-Type": "application/json"} if data else {})
            response = connection.getresponse()
            status = response.status
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        finally:
            connection.close()
    except TimeoutError:
        raise _Fail("model_timeout") from None
    except (OSError, http.client.HTTPException):
        raise _Fail("model_host_unavailable") from None
    if status == 404:
        raise _Fail("model_not_installed")
    if status != 200 or len(raw) > MAX_RESPONSE_BYTES:
        raise _Fail("model_reply_refused")
    try:
        value = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
        if type(value) is not dict:
            raise TypeError
    except (ValueError, TypeError, RecursionError):
        raise _Fail("model_reply_refused") from None
    return value


def _local_digest(inventory: list, model: str) -> str | None:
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


class LoopbackModelTransport:
    """M.I.O.'s `StructuredTransport` to the first pinned model the host holds.

    Construction raises `_Fail`-derived `MioModelUnavailable` through
    `open_transport`; a call raises `MioModelUnavailable(code)` and keeps the
    first code in `failure_code`.
    """

    def __init__(self, pins: ModelPins, *, unavailable, schema_for,
                 connection_factory=None, timeout: float = TIMEOUT_S):
        self._unavailable = unavailable
        self._schema_for = schema_for
        self._factory = connection_factory
        self.timeout = timeout
        self.calls: list = []
        self.failure_code: str | None = None
        self.last_model: str | None = None
        self.model_digest: str | None = None
        inventory = self._inventory()
        seen_wrong_digest = False
        for model, digest in pins.models:
            if set(re.split(r"[-._:]", model.lower())) & _REMOTE_WORDS:
                continue
            found = _local_digest(inventory, model)
            if found is None:
                continue
            if found != digest:
                seen_wrong_digest = True
                continue
            self.last_model, self.model_digest = model, digest
            return
        raise _Fail("model_digest_mismatch" if seen_wrong_digest else "model_not_installed")

    def _inventory(self) -> list:
        models = _call("/api/tags", timeout=INVENTORY_TIMEOUT_S,
                       connection_factory=self._factory).get("models")
        if type(models) is not list:
            raise _Fail("model_reply_refused")
        return models

    def _fail(self, code: str):
        if self.failure_code is None:
            self.failure_code = code
        return self._unavailable(code)

    def __call__(self, task: str, prompt: str) -> dict:
        if task not in MIO_TASKS:
            raise self._fail("model_reply_refused")
        if len(self.calls) >= MAX_MODEL_CALLS:
            raise self._fail("model_call_budget")
        started = time.monotonic()
        try:
            schema = self._schema_for(task, prompt)
            if _local_digest(self._inventory(), self.last_model) != self.model_digest:
                raise _Fail("model_digest_mismatch")
            self.calls.append({"task": task})
            data = _call("/api/chat", {
                "model": self.last_model, "messages": [{"role": "user", "content": prompt}],
                "format": schema, "stream": False, "think": False, "keep_alive": KEEP_ALIVE,
                "options": {"temperature": 0, "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT},
            }, timeout=self.timeout, connection_factory=self._factory)
            if data.get("model") != self.last_model or data.get("done_reason") != "stop":
                raise _Fail("model_reply_refused")
            message = data.get("message")
            content = message.get("content") if type(message) is dict else None
            if type(content) is not str or not content:
                raise _Fail("model_reply_refused")
            result = json.loads(content, parse_constant=_reject_constant)
            if type(result) is not dict:
                raise _Fail("model_reply_refused")
            if _local_digest(self._inventory(), self.last_model) != self.model_digest:
                raise _Fail("model_digest_mismatch")
        except _Fail as failed:
            raise self._fail(failed.code) from None
        except (ValueError, TypeError, RecursionError):
            raise self._fail("model_reply_refused") from None
        self.calls[-1]["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return result


def open_transport(pins: ModelPins, *, unavailable, schema_for, connection_factory=None,
                   timeout: float = TIMEOUT_S):
    """(transport, None) or (None, fallback reason) for the pinned models."""
    try:
        return LoopbackModelTransport(pins, unavailable=unavailable, schema_for=schema_for,
                                      connection_factory=connection_factory,
                                      timeout=timeout), None
    except _Fail as failed:
        return None, failed.code
