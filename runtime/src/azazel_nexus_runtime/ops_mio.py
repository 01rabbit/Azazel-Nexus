"""M.I.O. settings from the operator console (ADR-0028 D6 c, ADR-0030).

Two verbs of `az-opsd`:

- `mio.settings.state` (read-only, not recorded): the root-owned model pins,
  the operator's settings, and what the advice unit will use for the next
  incident, worked out by the same function the advice unit uses
  (`mio_model_settings.narrow`). Also whether this boot granted the advice
  unit, and the two fixed facts the screen states: the model host is not in
  this build and is not granted before HG-05 (ADR-0030 D5, Q4), and there is
  no external route (ADR-0014).
- `mio.settings.set` (the session only, as ADR-0028 D4; recorded): writes the operator's settings
  file. Route `local` with one or two models the pins name, in the order to
  try them, or route `none`. The file holds no digest; a model the pins do
  not name, a missing or refused pin file, and the external route are each
  refused before anything is written.

The settings file lives in `mio_model_settings.SETTINGS_DIRECTORY`, a setgid
`azops:azmioadvice 2750` directory: this service writes it as `azops` (no
root, no capability used), the advice unit reads it through its own primary
group. It is written whole to a temporary name, made `0640`, synced and
renamed, so the advice unit reads the old file or the new one, never a part.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, Optional

from .mio_model_settings import (
    ALLOWED_ORDER,
    PIN_FILE,
    SETTINGS_FILE,
    ModelPins,
    PinsRefused,
    SettingsRefused,
    narrow,
    read_model_pins,
    read_settings,
    settings_bytes,
    validate_settings,
)

__all__ = ["ADVICE_UNIT", "MioInvalid", "MioSettings", "Result", "validate_set"]

ADVICE_UNIT = "azazel-mio-advised.service"
#: Words the screen reads for the model host and the external route. Fixed
#: in this build: neither exists here.
MODEL_HOST = "not_in_this_build"
EXTERNAL = "not_available"
_ROUTE_WORDS = ("local", "none", "external")


class MioInvalid(Exception):
    """Arguments outside the verb's shape. Nothing was done."""


@dataclass(frozen=True)
class Result:
    code: str
    exit_status: str
    data: Optional[dict] = None
    record: Optional[dict] = None


def validate_set(arguments: Mapping) -> dict:
    """`{"route", "models"}` in shape. Whether they are allowed is `set`'s question.

    `external` passes the shape so that its refusal can say why in one
    sentence; it is never written.
    """
    if set(arguments) != {"route", "models"}:
        raise MioInvalid("arguments")
    route, models = arguments["route"], arguments["models"]
    if type(route) is not str or route not in _ROUTE_WORDS:
        raise MioInvalid("route")
    if route != "local" and models:
        raise MioInvalid("models")
    if (type(models) is not list or len(models) > len(ALLOWED_ORDER)
            or any(type(m) is not str or len(m) > 64 for m in models)):
        raise MioInvalid("models")
    return {"route": route, "models": list(models)}


#: Stands for a file that was refused, apart from one that is absent.
REFUSED = object()


def _state_of(value) -> tuple:
    if value is REFUSED:
        return ("refused", None)
    return ("absent", None) if value is None else ("loaded", value)


def _settings_word(settings: Optional[dict]) -> dict:
    if settings is None:
        return {"state": "absent", "route": None, "models": []}
    return {"state": "loaded", "route": settings["route"], "models": list(settings["models"])}


@dataclass
class MioSettings:
    """The two verbs, with every path and reader injectable for tests."""

    pins_path: Path = Path(PIN_FILE)
    settings_path: Path = Path(SETTINGS_FILE)
    pins_reader: Callable[[Path], Optional[ModelPins]] = field(default=read_model_pins)
    settings_reader: Callable[[Path], Optional[dict]] = field(default=read_settings)
    advice_granted: Callable[[], bool] = field(default=lambda: False)

    def _pins(self) -> tuple[str, Optional[ModelPins]]:
        """`(state, pins)`: state is `absent`, `refused` or `loaded`."""
        try:
            pins = self.pins_reader(self.pins_path)
        except PinsRefused:
            pins = REFUSED
        return _state_of(pins)

    def _settings(self) -> tuple[str, Optional[dict]]:
        """`(state, settings)`: state is `absent`, `refused` or `loaded`."""
        try:
            settings = self.settings_reader(self.settings_path)
        except SettingsRefused:
            settings = REFUSED
        return _state_of(settings)

    def state(self, arguments: dict) -> Result:
        pins_state, pins = self._pins()
        settings_state, settings = self._settings()
        effective = {"route": "none", "models": [], "reason": None}
        if pins_state == "absent":
            effective["reason"] = "no_model_pins"
        elif pins_state == "refused":
            effective["reason"] = "model_pins_refused"
        elif settings_state == "refused":
            effective["reason"] = "model_settings_refused"
        else:
            try:
                left = narrow(pins, settings)
            except SettingsRefused:
                left, effective["reason"] = None, "model_settings_refused"
            if left is not None:
                effective = {"route": "local", "models": list(left.names()), "reason": None}
            elif effective["reason"] is None:
                effective["reason"] = "model_off_by_operator"
        shown_settings = _settings_word(settings)
        shown_settings["state"] = settings_state
        return Result("mio_settings_read", "ok", {
            "pins": {"state": pins_state,
                     "models": [{"name": n, "digest": d} for n, d in (pins.models if pins else ())]},
            "settings": shown_settings,
            "effective": effective,
            "allowed_models": list(ALLOWED_ORDER),
            "advice_unit": "granted" if self.advice_granted() else "not_granted",
            "model_host": MODEL_HOST,
            "external": EXTERNAL,
        })

    def set(self, arguments: dict) -> Result:
        route, models = arguments["route"], arguments["models"]
        if route == "external":
            return Result("mio_external_not_available", "refused")
        try:
            wanted = validate_settings({"route": route, "models": models})
        except SettingsRefused:
            return Result("mio_model_not_pinned", "refused")
        if route == "local":
            pins_state, pins = self._pins()
            if pins_state == "absent":
                return Result("mio_no_pins", "refused")
            if pins_state == "refused":
                return Result("mio_pins_refused", "refused")
            try:
                narrow(pins, wanted)
            except SettingsRefused:
                return Result("mio_model_not_pinned", "refused")
        settings_state, before = self._settings()
        previous = _settings_word(before)
        previous["state"] = settings_state
        try:
            self._write(settings_bytes(wanted))
        except OSError:
            return Result("mio_settings_not_saved", "failed",
                          record={"before": previous, "after": None})
        return Result("mio_settings_saved", "ok", {"settings": dict(wanted, state="loaded")},
                      record={"before": previous, "after": dict(wanted)})

    def _write(self, body: bytes) -> None:
        directory = self.settings_path.parent
        fd, name = tempfile.mkstemp(dir=directory, prefix=".settings-")
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o640)
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.settings_path)
        finally:
            if os.path.lexists(name):
                os.unlink(name)
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
