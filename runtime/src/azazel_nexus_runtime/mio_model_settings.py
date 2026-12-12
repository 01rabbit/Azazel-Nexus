"""Which model M.I.O. advice may use: the pins and the operator's narrowing.

Two files decide it, and only the first can allow anything (ADR-0030 D4,
ADR-0028 D6 c):

- **The pin file** `/etc/azazel/mio-advice/model-pins.json`, owned by root and
  placed by an administrator. It is the allowlist and the digest authority:
  each model it names comes with its exact digest, and only models from
  `ALLOWED_MODELS` may be named. No file means no model.
- **The operator's settings** `/var/lib/azazel/state/mio-settings/settings.json`,
  written only by the operations service (`az-opsd`, account `azops`) when an
  operator presses 反映 on the console's M.I.O. screen. It names a route
  (`local` or `none`) and, for `local`, which pinned models to try and in what
  order. It never carries a digest, never names a model the pins do not, and
  has no word for an external route: it can only narrow what the pins allow.

The advice unit reads both before each incident (`narrow`). A settings file
that is not a regular `azops`-owned file readable by no one but its owner and
its group, a link, malformed, or naming a model the pins do not, is refused:
the advice unit then uses no model and records `model_settings_refused`. No
settings file means the pins as they are.

Standard library only. Neither `az-opsd` nor anything else reaches a model
through this module; the transport is `mio_model_transport`.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Callable, Optional

__all__ = [
    "ALLOWED_MODELS",
    "ALLOWED_ORDER",
    "PIN_FILE",
    "PINS_SCHEMA",
    "ROUTES",
    "SETTINGS_DIRECTORY",
    "SETTINGS_FILE",
    "SETTINGS_OWNER",
    "SETTINGS_SCHEMA",
    "ModelPins",
    "PinsRefused",
    "SettingsRefused",
    "narrow",
    "read_model_pins",
    "read_settings",
    "settings_bytes",
    "validate_settings",
]

#: The root-owned pin file (ADR-0030 D4).
PIN_FILE = "/etc/azazel/mio-advice/model-pins.json"
PINS_SCHEMA = "azazel-nexus/mio-model-pins/v1"
PINS_BYTES = 4096

#: ADR-0022's allowlist, in the order the console lists it. `qwen3.5:0.8b`
#: stays out (its pilot observation).
ALLOWED_ORDER = ("qwen3.5:2b", "qwen3:1.7b")
ALLOWED_MODELS = frozenset(ALLOWED_ORDER)
_DIGEST = re.compile(r"[0-9a-f]{64}")

#: The operator's narrowing (ADR-0028 D6 c). A setgid directory
#: `azops:azmioadvice 2750`: the operations service writes, the advice unit
#: reads through its own primary group, nobody else enters.
SETTINGS_DIRECTORY = "/var/lib/azazel/state/mio-settings"
SETTINGS_FILE = f"{SETTINGS_DIRECTORY}/settings.json"
SETTINGS_SCHEMA = "azazel-nexus/mio-advice-settings/v1"
SETTINGS_OWNER = "azops"
SETTINGS_BYTES = 1024
#: The routes an operator may choose. There is no external route: ADR-0014
#: holds, and the console shows that choice disabled.
ROUTES = ("local", "none")


class PinsRefused(Exception):
    """The pin file exists and is not acceptable."""


class SettingsRefused(Exception):
    """The settings file exists and is not acceptable, or asks for more than the pins."""


class ModelPins:
    """The models the pin file allows, in order, each with its digest."""

    def __init__(self, models: tuple[tuple[str, str], ...]):
        self.models = models

    def names(self) -> tuple[str, ...]:
        return tuple(name for name, _ in self.models)


def _root_owned(info: os.stat_result) -> bool:
    return info.st_uid == 0 and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _read_bounded(path, limit: int, owner_ok, refused: type[Exception]) -> Optional[bytes]:
    """The file's bytes, None when it is absent, `refused` otherwise.

    The last component is opened without following a link; the file must be
    a regular file that `owner_ok` accepts and at most `limit` bytes.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise refused() from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not owner_ok(info):
            raise refused()
        raw = os.read(fd, limit + 1)
    except OSError:
        raise refused() from None
    finally:
        os.close(fd)
    if len(raw) > limit:
        raise refused()
    return raw


def read_model_pins(path: str | Path = PIN_FILE, *, owner_ok=_root_owned) -> ModelPins | None:
    """The pinned models, None when the file is absent, `PinsRefused` otherwise.

    `{"schema": PINS_SCHEMA, "models": [{"name": "qwen3.5:2b", "digest":
    "<64 hex>"}]}`: one to two models from `ALLOWED_MODELS`, each once.
    """
    raw = _read_bounded(path, PINS_BYTES, owner_ok, PinsRefused)
    if raw is None:
        return None
    try:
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


# -- the operator's settings ---------------------------------------------------------


def validate_settings(value) -> dict:
    """The settings as `{"route", "models"}`, or `SettingsRefused`.

    `route` is `local` or `none`. For `local`, `models` is one or two models
    from `ALLOWED_MODELS`, each once, in the order to try them; for `none`
    it is empty. Whether the pins name them is `narrow`'s question.
    """
    if type(value) is not dict or set(value) != {"route", "models"}:
        raise SettingsRefused()
    route, models = value["route"], value["models"]
    if type(route) is not str or route not in ROUTES or type(models) is not list:
        raise SettingsRefused()
    if route == "none":
        if models:
            raise SettingsRefused()
        return {"route": "none", "models": []}
    if (not 1 <= len(models) <= len(ALLOWED_MODELS) or len(set(map(repr, models))) != len(models)
            or any(type(m) is not str or m not in ALLOWED_MODELS for m in models)):
        raise SettingsRefused()
    return {"route": "local", "models": list(models)}


def settings_bytes(settings: dict) -> bytes:
    """The file the operations service writes for validated settings."""
    checked = validate_settings(settings)
    return json.dumps({"schema": SETTINGS_SCHEMA, **checked}, sort_keys=True,
                      separators=(",", ":")).encode("utf-8") + b"\n"


def _owner_uid() -> Optional[int]:
    import pwd  # noqa: PLC0415 - only on the host that has the account

    try:
        return pwd.getpwnam(SETTINGS_OWNER).pw_uid
    except KeyError:
        return None


def settings_owner_ok(info: os.stat_result, *, owner_uid: Callable[[], Optional[int]] = _owner_uid) -> bool:
    """Owned by `azops` (never root), and nobody else may write or read it.

    Accepted modes are those of `0640` and narrower: no write for the group,
    nothing for others, no execute bit.
    """
    uid = owner_uid()
    return (uid is not None and uid != 0 and info.st_uid == uid
            and not info.st_mode & (stat.S_IXUSR | stat.S_IWGRP | stat.S_IXGRP | stat.S_IRWXO))


def read_settings(path: str | Path = SETTINGS_FILE, *, owner_ok=settings_owner_ok) -> dict | None:
    """The operator's settings, None when there is no file, `SettingsRefused` otherwise."""
    raw = _read_bounded(path, SETTINGS_BYTES, owner_ok, SettingsRefused)
    if raw is None:
        return None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise SettingsRefused() from None
    if type(value) is not dict or value.get("schema") != SETTINGS_SCHEMA:
        raise SettingsRefused()
    return validate_settings({key: item for key, item in value.items() if key != "schema"})


def narrow(pins: ModelPins, settings: dict | None) -> ModelPins | None:
    """The pins the settings leave, in the settings' order; None for `none`.

    No settings: the pins as they are. Settings that name a model the pins do
    not are refused whole (`SettingsRefused`), never partly used: the pins
    may have changed since the operator chose, and a choice that no longer
    fits is not guessed at. Digests always come from the pins.
    """
    if settings is None:
        return pins
    if settings["route"] == "none":
        return None
    digests = dict(pins.models)
    if any(name not in digests for name in settings["models"]):
        raise SettingsRefused()
    return ModelPins(tuple((name, digests[name]) for name in settings["models"]))
