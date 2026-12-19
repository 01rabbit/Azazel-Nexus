"""Run offline continuity contracts in their own interpreter and import namespace."""
from pathlib import Path
import subprocess
import sys


def test_continuity_contracts():
    suite = Path(__file__).resolve().parents[2] / "tools" / "continuity-review"
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-m", "unittest", "discover", "-s", str(suite), "-v"],
        cwd=suite, capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 0, result.stderr
    for module in ("continuity", "scope", "management_path", "lifecycle", "maintenance", "diagnostics"):
        assert f"test_{module}." in result.stderr, result.stderr
