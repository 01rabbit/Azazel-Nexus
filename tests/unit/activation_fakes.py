"""Fakes for the activation pass's time budget and narrowing.

``FakeClock`` is monotonic time that only advances when something sleeps, so
that a bound is exact and nothing sleeps. ``ModelManager`` is a
``RecordingUnitManager`` that keeps a timeline of its unit operations.
"""

from __future__ import annotations

from azazel_nexus.activation import CORE_UNITS
from azazel_nexus_runtime.units import RecordingUnitManager


class FakeClock:
    """Monotonic time that only advances when something sleeps."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class ModelManager(RecordingUnitManager):
    """A recording manager over the governed units, with a timeline of masks."""

    def __init__(self, *, enabled=(), timeline: list | None = None, **kwargs) -> None:
        super().__init__((d.name for d in CORE_UNITS), **kwargs)
        self.on_mask = None
        for unit in enabled:
            self.unmask_and_enable(unit)
        self.calls.clear()
        self.timeline = timeline if timeline is not None else []

    def mask(self, unit: str) -> None:
        if self.on_mask is not None:
            self.on_mask(unit)
        super().mask(unit)
        self.timeline.append(("mask", unit))

