"""Review-only serialized OS session with conservative pre-expiry withdrawal."""

import time

from tools.os_guard_controller import Unsafe, boottime
from tools.os_guard_session import Session
from tools.os_listener_inventory import check_listeners


_POLL_SECONDS = 0.1
_WINDOW_NS = 1_250_000_000
_MAX_OFFSET_CHANGE = 50_000_000


class SweepWindow:
    """Called inside the existing shared ledger barrier by Guard.reconcile."""

    def __init__(self, reader):
        self.reader = reader
        self.offset = None
        self.deadline = None

    def __call__(self):
        snap = self.reader()
        now = boottime()
        offset = time.time_ns() - now
        if self.offset is not None and abs(offset - self.offset) > _MAX_OFFSET_CHANGE:
            raise Unsafe("clock discontinuity")
        if self.offset is None:
            self.offset = offset
        # The reader took the minimum of both Edge clocks and OS validity.
        # End the epoch early, before an autonomous due-release iteration.
        if (snap.valid_until_ns - now <= _WINDOW_NS
                or self.deadline is not None and now >= self.deadline):
            raise Unsafe("withdraw before release")
        self.deadline = snap.valid_until_ns - _WINDOW_NS
        return snap


class SupervisedSession(Session):
    """Call serve once, on the sole OS writer. No grant survives a failed check."""

    def __init__(self, *, expected, inherited, management, **kwargs):
        check_listeners(management, expected, inherited)
        self._inventory = (management, expected, dict(inherited))
        super().__init__(management=management, **kwargs)

    def _prepare_reader(self, reader):
        self._window = SweepWindow(reader)
        return self._window

    def _preflight(self):
        check_listeners(*self._inventory)

    def serve(self, stop):
        """A supervisor exit withdraws only OS leases. Edge retains its own sweeper."""
        try:
            while not stop.is_set():
                self.reconcile()
                budget = self._window.deadline - boottime()
                if budget <= 0:
                    break
                if stop.wait(min(_POLL_SECONDS, budget / 1_000_000_000)):
                    break
                if boottime() >= self._window.deadline:
                    break
        finally:
            with self._lock:
                if not self._closed:
                    self._closed = True
                    self._guard.withdraw()
