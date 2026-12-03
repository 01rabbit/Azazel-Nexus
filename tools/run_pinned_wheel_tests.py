"""Run whole test files that use pytest.importorskip for M.I.O. or Fabric."""

from __future__ import annotations

import ast
import os
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = {"azazel_fabric", "azazel_mio"}

# Number of passing cases on the pinned dependency suite, by file. Review
# changes to these floors alongside any corresponding changes to the tests.
MINIMUM_PASSES: dict[str, int] = {
    "tests/unit/test_activation_evidence_binding.py": 31,
    "tests/unit/test_commissioning_approval.py": 23,
    "tests/unit/test_commissioning_evidence.py": 20,
    "tests/unit/test_commissioning_fabric.py": 12,
    "tests/unit/test_commissioning_retained_review.py": 20,
    "tests/unit/test_commissioning_retained_storage.py": 24,
    "tests/unit/test_current_inventory_binding.py": 13,
    "tests/unit/test_deception_removal_migration.py": 10,
    "tests/unit/test_deterministic_guidance.py": 13,
    "tests/unit/test_edge_intake_fabric.py": 2,
    "tests/unit/test_edge_loop_status.py": 37,
    "tests/unit/test_evidence_refs.py": 88,
    "tests/unit/test_fabric_boundary.py": 18,
    "tests/unit/test_fabric_explanation_projection.py": 25,
    "tests/unit/test_fabric_tested_tuple.py": 35,
    "tests/unit/test_hardware_projection.py": 11,
    "tests/unit/test_incident_explain.py": 139,
    "tests/unit/test_inventory_fabric.py": 11,
    "tests/unit/test_knowledge_lookup.py": 91,
    "tests/unit/test_mio_fast_assistance.py": 39,
    "tests/unit/test_platform_profile.py": 90,
    "tests/unit/test_resource_projection.py": 27,
    "tests/unit/test_runtime_commissioning_input.py": 13,
    "tests/unit/test_runtime_mio_commissioning.py": 55,
    "tests/unit/test_runtime_proposal_export.py": 36,
    "tests/unit/test_runtime_proposal_review.py": 13,
    "tests/unit/test_status_claims.py": 31,
    "tests/unit/test_topology_projection.py": 16,
}


def depends_on_pinned_wheel(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if isinstance(function, ast.Attribute):
            name = function.attr
        elif isinstance(function, ast.Name):
            name = function.id
        else:
            continue
        if name != "importorskip":
            continue
        module = node.args[0] if node.args else next(
            (keyword.value for keyword in node.keywords if keyword.arg == "modname"), None
        )
        if (isinstance(module, ast.Constant) and isinstance(module.value, str)
                and module.value.partition(".")[0] in PACKAGES):
            return True
    return False


class WheelTestReport:
    def __init__(self) -> None:
        self.passed: Counter[str] = Counter()
        self.missing: list[str] = []

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when == "call" and report.passed:
            self.passed[report.nodeid.partition("::")[0]] += 1

    def importorskip(self, modname: str, *args, **kwargs):
        try:
            return self.original_importorskip(modname, *args, **kwargs)
        except pytest.skip.Exception as exc:
            if modname.partition(".")[0] in PACKAGES:
                self.missing.append(f"{modname}: {exc}")
            raise

    original_importorskip = staticmethod(pytest.importorskip)


def main() -> int:
    discovered = {
        path.relative_to(ROOT).as_posix()
        for path in (ROOT / "tests").rglob("test_*.py")
        if depends_on_pinned_wheel(path)
    }
    if not discovered:
        print("ERROR: no pinned dependency test files discovered", file=sys.stderr)
        return 1

    os.chdir(ROOT)
    report = WheelTestReport()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pytest, "importorskip", report.importorskip)
        status = pytest.main(["-q", "-rs", *sorted(discovered)], plugins=[report])

    failed = False
    for path in sorted(discovered | MINIMUM_PASSES.keys()):
        count = report.passed[path]
        minimum = MINIMUM_PASSES.get(path)
        print(f"{path}: {count} passed (minimum {minimum})")
        if path not in discovered:
            print(f"ERROR: {path} no longer matches the test discovery rule", file=sys.stderr)
            failed = True
        elif minimum is None:
            print(f"ERROR: {path} needs a passing-test floor", file=sys.stderr)
            failed = True
        elif count == 0 or count < minimum:
            print(f"ERROR: {path} passed fewer than the required cases", file=sys.stderr)
            failed = True

    for error in report.missing:
        print(f"ERROR: pinned dependency skipped a test: {error}", file=sys.stderr)
    return int(status or failed or bool(report.missing))


if __name__ == "__main__":
    sys.exit(main())
