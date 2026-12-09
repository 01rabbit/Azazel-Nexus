"""The resources section's reader (ADR-0020): read-only, bounded, honest."""

import builtins
import os
import shutil
from pathlib import Path

import pytest

from azazel_nexus import host_resources
from azazel_nexus.host_resources import read_resources

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "host-resources"


def _tree(tmp_path) -> Path:
    root = tmp_path / "root"
    shutil.copytree(FIXTURE, root)
    return root


def _opened(monkeypatch):
    seen = []
    real = builtins.open

    def spy(path, mode="r", *args, **kwargs):
        seen.append((str(path), mode))
        return real(path, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy)
    return seen


def test_the_fixture_tree_reads_as_measured_values():
    r = read_resources(FIXTURE)
    assert r["pressure"]["cpu"]["some"] == {"avg10": 0.0, "avg60": 0.12, "avg300": 0.05,
                                            "total_us": 123456}
    assert r["memory"]["available_bytes"] == 6000000 * 1024
    assert r["load"]["avg15"] == 0.3
    assert r["power"]["mains"] == [{"index": 0, "online": True}]
    battery = r["power"]["batteries"][0]
    assert battery["charge_state"] == "Not charging" and battery["capacity_percent"] == 99
    assert battery["power_now_uw"] == 0 and battery["not_reported"] == []
    # Only the package zone, never the ACPI zone beside it.
    assert r["thermal"]["package_celsius"] == [41.0]
    assert r["throttle"] == {"status": "measured", "reason_code": None, "cpus_read": 2,
                             "core_events": 0, "package_events": 0}


def test_every_file_is_opened_read_only_and_none_names_an_identity(monkeypatch):
    seen = _opened(monkeypatch)
    read_resources(FIXTURE)
    assert seen and all(mode == "rb" for _, mode in seen)
    names = {Path(path).name for path, _ in seen}
    assert not names & {"serial_number", "model_name", "manufacturer", "energy_full_design",
                        "energy_uj", "uevent"}
    # The ACPI zone's type is read to skip it; its temperature is not.
    assert not any(path.endswith("thermal_zone0/temp") for path, _ in seen)
    # The pressure files are world-writable on a host: read, never written.
    assert {path for path, mode in seen if "/pressure/" in path} and all(
        mode == "rb" for path, mode in seen if "/pressure/" in path)


def test_an_empty_root_is_unknown_absent_and_never_zero(tmp_path):
    r = read_resources(tmp_path)
    groups = [*r["pressure"].values(), r["memory"], r["load"], r["power"], r["thermal"], r["throttle"]]
    assert all(g["status"] == "unknown" and g["reason_code"] == "absent" for g in groups)
    assert r["memory"]["available_bytes"] is None and r["load"]["avg1"] is None
    assert r["throttle"]["core_events"] is None and r["thermal"]["package_celsius"] == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 file")
def test_an_unreadable_file_is_permission_denied(tmp_path):
    root = _tree(tmp_path)
    target = root / "proc" / "pressure" / "io"
    target.chmod(0)
    try:
        r = read_resources(root)
    finally:
        target.chmod(0o644)
    assert r["pressure"]["io"] == {"status": "unknown", "reason_code": "permission_denied",
                                   "some": None, "full": None}
    assert r["pressure"]["cpu"]["status"] == "measured"


@pytest.mark.parametrize("relative, text, group", [
    ("proc/pressure/cpu", "some avg10=x avg60=0 avg300=0 total=1\n", ("pressure", "cpu")),
    ("proc/meminfo", "MemTotal: 10 MB\nMemAvailable: 5 kB\n", ("memory",)),
    ("proc/loadavg", "nan\n", ("load",)),
    ("proc/loadavg", "x" * 5000, ("load",)),
])
def test_a_malformed_file_is_unparsable(tmp_path, relative, text, group):
    root = _tree(tmp_path)
    (root / relative).write_text(text)
    section = read_resources(root)
    for key in group:
        section = section[key]
    assert section["status"] == "unknown" and section["reason_code"] == "unparsable"


def test_a_battery_value_the_kernel_does_not_report_is_none_not_zero(tmp_path):
    root = _tree(tmp_path)
    battery = root / "sys" / "class" / "power_supply" / "BAT0"
    (battery / "power_now").unlink()
    (battery / "status").write_text("Exploding\n")
    (battery / "capacity").write_text("250\n")
    entry = read_resources(root)["power"]["batteries"][0]
    assert entry["power_now_uw"] is None and entry["charge_state"] is None
    assert entry["capacity_percent"] is None
    assert set(entry["not_reported"]) == {"power_now_uw", "charge_state", "capacity_percent"}


def test_supplies_are_keyed_by_kind_and_index_not_by_name(tmp_path):
    root = _tree(tmp_path)
    supplies = root / "sys" / "class" / "power_supply"
    (supplies / "BAT0").rename(supplies / "VENDOR-SERIAL-123")
    power = read_resources(root)["power"]
    assert "VENDOR-SERIAL-123" not in repr(power)
    assert power["batteries"][0]["index"] == 0


def test_an_out_of_range_temperature_is_not_shown(tmp_path):
    root = _tree(tmp_path)
    (root / "sys" / "class" / "thermal" / "thermal_zone1" / "temp").write_text("999000\n")
    assert read_resources(root)["thermal"] == {"status": "unknown", "reason_code": "unparsable",
                                               "package_celsius": [], "high_celsius": 100.0,
                                               "crit_celsius": 100.0}


def test_a_failing_group_leaves_the_others(monkeypatch):
    def boom(*_):
        raise RuntimeError("SECRET")
    monkeypatch.setattr(host_resources, "_thermal", boom)
    r = read_resources(FIXTURE)
    assert r["thermal"] == {"status": "unknown", "reason_code": "unparsable"}
    assert r["memory"]["status"] == "measured"
    assert "SECRET" not in repr(r)


def test_the_status_section_names_what_it_does_not_read(monkeypatch):
    from azazel_nexus import status_view

    monkeypatch.setattr(status_view, "_resources_root", FIXTURE)
    section = status_view._resources(1.0)
    assert section["status"] == "measured" and section["reason_code"] is None
    assert section["source"] == {"kind": "host_files_at_read", "observed_at": 1.0,
                                 "not_read": list(status_view.RESOURCES_NOT_READ)}
    assert "rapl_energy" in section["source"]["not_read"]


def test_no_group_measured_is_unknown_with_a_code(tmp_path, monkeypatch):
    from azazel_nexus import status_view

    monkeypatch.setattr(status_view, "_resources_root", tmp_path)
    section = status_view._resources(1.0)
    assert (section["status"], section["reason_code"]) == ("unknown", "no_resource_measured")
    assert "no_resource_measured" in status_view.REASON_CODES


def test_the_cpu_package_limits_are_the_hardwares_own(tmp_path):
    r = read_resources(FIXTURE)["thermal"]
    assert (r["high_celsius"], r["crit_celsius"]) == (100.0, 100.0)
    root = _tree(tmp_path)
    hwmon = root / "sys" / "class" / "hwmon" / "hwmon2"
    (hwmon / "temp1_crit").unlink()
    (hwmon / "name").write_text("acpitz\n")
    limits = read_resources(root)["thermal"]
    assert limits["high_celsius"] is None and limits["crit_celsius"] is None
