"""A chain found broken while serving ends nothing (#458).

Each daemon: the request that meets the break is refused with a fixed reason,
every later request is refused, the process keeps serving, and the ledger is
not touched again (a refusal is counted as unrecorded instead).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from azazel_nexus.audit import AuditChainBroken
from azazel_nexus_runtime import mio_locald, mio_referenced, runtime_paths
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
    for name in ("mio_local_state_dir", "mio_reference_state_dir"):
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


def test_locald_breaks_to_a_fixed_refusal_and_stops_touching_the_ledger(monkeypatch, tmp_path):
    class Service:
        def __init__(self, **kw):
            pass

        def set_playbooks(self, library):
            pass

        def handle(self, request, *, audit):
            audit({"event_type": "mio.local.request"})
            return {"outcome": "advisory"}

    served = _serve(mio_locald, monkeypatch, tmp_path, PlaybookSelectionHolder=_selection(),
                    LocalRuntimeService=Service)
    assert served["handler"](object()) == {"outcome": "advisory"}
    FakeLedger.broken = True
    _refused(served["handler"])
    FakeLedger.broken = False
    attempted = len(FakeLedger.calls)
    _refused(served["handler"])
    assert len(FakeLedger.calls) == attempted
    _transport_refusal_does_not_end_or_touch(served)


def test_locald_refuses_a_request_whose_break_was_swallowed_inside(monkeypatch, tmp_path):
    class Service:
        def __init__(self, **kw):
            pass

        def set_playbooks(self, library):
            pass

        def handle(self, request, *, audit):
            try:
                audit({"event_type": "mio.local.request"})
            except Exception:  # noqa: BLE001 - an optional path swallowing the failure
                pass
            return {"outcome": "advisory"}

    served = _serve(mio_locald, monkeypatch, tmp_path, PlaybookSelectionHolder=_selection(),
                    LocalRuntimeService=Service)
    FakeLedger.broken = True
    _refused(served["handler"])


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


def test_locald_periodic_work_survives_a_break_and_still_revokes(monkeypatch, tmp_path):
    from azazel_nexus_runtime import model_admission_evidence as evidence

    withdrawn = []

    class Holder:
        reading = SimpleNamespace(embedding=None)

        def start(self, *, audit):
            return self.reading

        def refresh(self, *, withdraw, audit):
            withdraw()
            withdrawn.append(1)
            audit({"event_type": "mio.local.admission"})

        def close(self):
            pass

    class Service:
        def __init__(self, **kw):
            self._retriever = object()

        def set_playbooks(self, library):
            pass

    monkeypatch.setattr(evidence, "AdmissionHolder", Holder)
    monkeypatch.setattr(evidence, "POLL_INTERVAL_SECONDS", 0)
    served = _serve(mio_locald, monkeypatch, tmp_path, PlaybookSelectionHolder=_selection(),
                    LocalRuntimeService=Service)
    FakeLedger.broken = True
    attempted = len(FakeLedger.calls)
    assert served["stop"]() is False  # no exit
    assert served["stop"]() is False
    assert len(withdrawn) == 2, "the revocation must still run"
    assert len(FakeLedger.calls) <= attempted + 1  # only the first detection touched it
    FakeLedger.broken = False
    settled = len(FakeLedger.calls)
    served["stop"]()
    assert len(FakeLedger.calls) == settled


def test_locald_stops_the_request_when_the_break_is_found_by_its_admission_refresh(
        monkeypatch, tmp_path):
    from azazel_nexus_runtime import model_admission_evidence as evidence

    touched = []

    class Holder:
        reading = SimpleNamespace(embedding=None)

        def start(self, *, audit):
            return self.reading

        def refresh(self, *, withdraw, audit):
            withdraw()
            touched.append("revoked")
            audit({"event_type": "mio.local.admission"})

        def close(self):
            pass

    class Service:
        def __init__(self, **kw):
            pass

        def set_playbooks(self, library):
            touched.append("playbooks")

        def handle(self, request, *, audit):
            touched.append("lookup")
            return {"outcome": "advisory"}

    monkeypatch.setattr(evidence, "AdmissionHolder", Holder)
    served = _serve(mio_locald, monkeypatch, tmp_path, PlaybookSelectionHolder=_selection(),
                    LocalRuntimeService=Service)
    FakeLedger.break_on = {"mio.local.admission"}
    _refused(served["handler"])
    assert touched == ["revoked"], touched


def test_locald_does_not_start_new_work_when_the_revocation_record_made_a_debt(monkeypatch, tmp_path):
    """#467: the revocation done, its record unwritten: nothing new starts for the request."""
    from azazel_nexus_runtime import model_admission_evidence as evidence

    started = []

    class Holder:
        reading = SimpleNamespace(embedding=None)

        def start(self, *, audit):
            return self.reading

        def refresh(self, *, withdraw, audit):
            withdraw()
            audit({"event_type": "mio.local.admission"})

        def close(self):
            pass

    class Service:
        def __init__(self, **kw):
            self._retriever = object()

        def set_playbooks(self, library):
            pass

        def handle(self, request, *, audit):
            started.append(request)
            return {"outcome": "assessed"}

    monkeypatch.setattr(evidence, "AdmissionHolder", Holder)
    served = _serve(mio_locald, monkeypatch, tmp_path, PlaybookSelectionHolder=_selection(),
                    LocalRuntimeService=Service)
    FakeLedger.unavailable_on = {"mio.local.admission", "audit.late_record"}
    _refused(served["handler"])
    assert started == []
    FakeLedger.unavailable_on = set()
    assert served["handler"](object()) == {"outcome": "assessed"}     # settled, then served
    assert len(started) == 1


def test_locald_admission_diagnostic_is_the_fixed_refusal_when_its_settling_finds_the_break(
        monkeypatch, tmp_path):
    """#467: a debt is owed; the admission diagnostic settles it, and the settling
    finds the chain broken. That same request gets the fixed refusal of #458,
    not "not admitted"."""
    from azazel_nexus_runtime import model_admission_evidence as evidence

    class Holder:
        reading = SimpleNamespace(embedding=None)

        def start(self, *, audit):
            return self.reading

        def refresh(self, *, withdraw, audit):
            withdraw()
            audit({"event_type": "mio.local.admission"})

        def close(self):
            pass

    class Service:
        def __init__(self, **kw):
            self._retriever = object()

        def set_playbooks(self, library):
            pass

        def handle(self, request, *, audit):
            return {"outcome": "assessed"}

    monkeypatch.setattr(evidence, "AdmissionHolder", Holder)
    served = _serve(mio_locald, monkeypatch, tmp_path, PlaybookSelectionHolder=_selection(),
                    LocalRuntimeService=Service)
    FakeLedger.unavailable_on = {"mio.local.admission", "audit.late_record"}
    _refused(served["handler"])                       # the revocation's record is owed
    FakeLedger.unavailable_on = set()
    FakeLedger.break_on = {"audit.late_record"}       # settling it finds the break
    admission = SimpleNamespace(verb=SimpleNamespace(name=mio_locald.ADMISSION_VERB.name))
    with pytest.raises(RequestRefused) as refused:
        served["handler"](admission)
    assert refused.value.refusal is Refusal.VERB_UNAVAILABLE
    _refused(served["handler"])                       # and every request after it
