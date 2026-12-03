"""A chain found broken while serving ends nothing (#458).

Each daemon: the request that meets the break is refused with a fixed reason,
every later request is refused, the process keeps serving, and the ledger is
not touched again (a refusal is counted as unrecorded instead).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from azazel_nexus.audit import AuditChainBroken
from azazel_nexus_runtime import mio_referenced, runtime_paths
from azazel_nexus_runtime.protocol import Refusal, RequestRefused


class FakeLedger:
    broken = False
    break_on: set = set()
    unavailable_on: set = set()
    calls: list = []

    def __init__(self, path):
        self.path = SimpleNamespace(open=lambda *a, **k: open("/dev/null", *a, **k))

    def verify(self, **_kwargs):
        pass

    def append(self, event):
        FakeLedger.calls.append(event["event_type"])
        if FakeLedger.broken or event["event_type"] in FakeLedger.break_on:
            raise AuditChainBroken("fixture broken tail")
        if event["event_type"] in FakeLedger.unavailable_on:
            from azazel_nexus.audit import AuditUnavailable
            raise AuditUnavailable("fixture write failure")


def _serve(module, monkeypatch, tmp_path, **patches):
    FakeLedger.broken, FakeLedger.calls, FakeLedger.break_on = False, [], set()
    FakeLedger.unavailable_on = set()
    monkeypatch.setattr(runtime_paths, "ROOT", tmp_path)
    for name in ("mio_reference_state_dir",):
        getattr(runtime_paths, name)().mkdir(parents=True, exist_ok=True)
    captured = {}
    monkeypatch.setattr(module, "AuditLedger", FakeLedger)
    monkeypatch.setattr(module, "serve_forever", lambda **kw: captured.update(kw) or 0)
    monkeypatch.setattr(module.PrincipalPolicy, "resolve", lambda **kw: "policy")
    for name, value in patches.items():
        monkeypatch.setattr(module, name, value)
    assert module.main([]) == 0
    return captured


def _refused(handler):
    with pytest.raises(RequestRefused) as refused:
        handler(object())
    assert refused.value.refusal is Refusal.VERB_UNAVAILABLE


def _transport_refusal_does_not_end_or_touch(served):
    before = len(FakeLedger.calls)
    served["audit"]({"event_type": "runtime.request_refused", "reason": "x"})
    served["audit"]({"event_type": "runtime.request_refused", "reason": "x"})
    assert len(FakeLedger.calls) == before, "the ledger was touched after the break"


def _selection():
    class Holder:
        selection = SimpleNamespace(reason="r")

        def __init__(self, **kw):
            pass

        def refresh(self, *, audit):
            return None

    return Holder


def test_referenced_breaks_to_a_fixed_refusal_and_stops_touching_the_ledger(monkeypatch, tmp_path):
    class Service:
        def set_playbooks(self, library, reason):
            pass

        def handle(self, request):
            return {"outcome": "advisory", "reason": None}

    served = _serve(mio_referenced, monkeypatch, tmp_path, PlaybookSelectionHolder=_selection(),
                    ReferenceService=Service)
    assert served["handler"](object())["outcome"] == "advisory"
    FakeLedger.broken = True
    _refused(served["handler"])
    FakeLedger.broken = False
    attempted = len(FakeLedger.calls)
    _refused(served["handler"])
    assert len(FakeLedger.calls) == attempted
    _transport_refusal_does_not_end_or_touch(served)


