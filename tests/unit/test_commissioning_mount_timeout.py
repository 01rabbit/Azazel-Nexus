"""The commissioning mount timeout against the measured unlock (ADR-0025)."""

import importlib.util
import json
import math
import os
import subprocess
import sys
from pathlib import Path

import pytest
from azazel_nexus_runtime import commissioning_mount_timeout as cmt

REPO = Path(__file__).resolve().parents[2]
UID = os.getuid()
BOOT = "0123456789abcdef0123456789abcdef"
LINE = ("/dev/mapper/azn-commissioning /etc/azazel/commissioning ext4 "
        "nodev,nosuid,noexec,nofail{opt},x-systemd.mount-timeout=30s 0 0\n")


@pytest.fixture
def tool():
    spec = importlib.util.spec_from_file_location(
        "_cmt_tool", REPO / "tools" / "commissioning_mount_timeout.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fstab(root, timeout="300s"):
    opt = "" if timeout is None else f",x-systemd.device-timeout={timeout}"
    path = root / "etc" / "fstab"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# comment\nUUID=x / ext4 defaults 0 1\n" + LINE.format(opt=opt))
    path.chmod(0o644)


def _record(root, *seconds):
    path = root / cmt.RECORD
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"schema": cmt.RECORD_SCHEMA, "measurements": [
        {"boot_id": f"{i:032x}", "unlock_s": s} for i, s in enumerate(seconds)]}))
    path.chmod(0o644)


@pytest.mark.parametrize("text, seconds", [
    ("300", 300), ("300s", 300), ("5min", 300), ("1min30s", 90), ("1.5min", 90),
    ("2h", 7200), ("500ms", 0.5), ("0", math.inf), ("infinity", math.inf), ("0s", math.inf),
])
def test_time_spans_are_read_as_systemd_reads_them(text, seconds):
    assert cmt.parse_time_span(text) == seconds


@pytest.mark.parametrize("text", ["", "abc", "5 min", "5parsecs", "-5s", "s5"])
def test_an_unreadable_time_span_is_refused(text):
    with pytest.raises(cmt.MountTimeoutRefused, match="timeout_unparsable"):
        cmt.parse_time_span(text)


def test_the_configured_timeout_is_read_from_the_mount_line_only():
    assert cmt.configured_device_timeout("UUID=x / ext4 defaults 0 1\n") is None
    assert cmt.configured_device_timeout(LINE.format(opt=",x-systemd.device-timeout=60s")) == 60
    # Without the option systemd's default applies.
    assert cmt.configured_device_timeout(LINE.format(opt="")) == 90
    # A commented-out line is no line.
    assert cmt.configured_device_timeout("#" + LINE.format(opt="")) is None


@pytest.mark.parametrize("text, label", [
    (LINE.format(opt="") * 2, "mount_listed_twice"),
    (LINE.format(opt=",x-systemd.device-timeout=60s,x-systemd.device-timeout=300s"),
     "timeout_given_twice"),
])
def test_an_ambiguous_fstab_is_refused(text, label):
    with pytest.raises(cmt.MountTimeoutRefused, match=label):
        cmt.configured_device_timeout(text)


def test_before_three_measurements_the_minimum_is_300_seconds():
    assert cmt.minimum_device_timeout([]) == 300
    assert cmt.minimum_device_timeout([{"unlock_s": 10}, {"unlock_s": 10}]) == 300


def test_after_three_measurements_the_minimum_is_the_longest_times_two_rounded_up():
    assert cmt.minimum_device_timeout(
        [{"unlock_s": 51.2}, {"unlock_s": 60.1}, {"unlock_s": 55}]) == 121


@pytest.mark.parametrize("timeout, measured, label", [
    ("60s", (), "below_minimum"),            # the pilot's setting, before measurement
    ("300s", (), "ok"),
    ("60s", (51.0, 60.0, 55.0), "below_minimum"),
    ("120s", (51.0, 60.0, 55.0), "ok"),
    ("119s", (51.0, 60.0, 55.0), "below_minimum"),
    (None, (51.0, 60.0, 55.0), "below_minimum"),   # systemd's 90 s default
    ("infinity", (), "ok"),
])
def test_the_check_compares_the_configured_timeout_with_the_minimum(tmp_path, timeout,
                                                                     measured, label):
    _fstab(tmp_path, timeout)
    if measured:
        _record(tmp_path, *measured)
    finding = cmt.check_mount_timeout(tmp_path, owner_uid=UID)
    assert finding.label == label
    assert finding.measurements == len(measured)


def test_a_host_without_the_mount_line_has_nothing_to_check(tmp_path):
    assert cmt.check_mount_timeout(tmp_path, owner_uid=UID).label == "not_configured"
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "fstab").write_text("UUID=x / ext4 defaults 0 1\n")
    assert cmt.check_mount_timeout(tmp_path, owner_uid=UID).label == "not_configured"


@pytest.mark.parametrize("document", [
    "not json",
    {"schema": "other/v1", "measurements": []},
    {"schema": cmt.RECORD_SCHEMA, "measurements": [{"boot_id": BOOT, "unlock_s": -1}]},
    {"schema": cmt.RECORD_SCHEMA, "measurements": [{"boot_id": BOOT, "unlock_s": 5}] * 2},
    {"schema": cmt.RECORD_SCHEMA, "measurements": [{"boot_id": "x", "unlock_s": 5}]},
    {"schema": cmt.RECORD_SCHEMA, "measurements": [{"boot_id": BOOT, "unlock_s": True}]},
    {"schema": cmt.RECORD_SCHEMA, "measurements": [], "extra": 1},
])
def test_a_malformed_record_is_refused_not_read_as_unmeasured(tmp_path, document):
    _fstab(tmp_path)
    path = tmp_path / cmt.RECORD
    path.parent.mkdir(parents=True)
    path.write_text(document if isinstance(document, str) else json.dumps(document))
    with pytest.raises(cmt.MountTimeoutRefused, match="record_malformed"):
        cmt.check_mount_timeout(tmp_path, owner_uid=UID)


def test_a_record_or_fstab_writable_by_others_or_owned_by_another_account_is_refused(tmp_path):
    _fstab(tmp_path)
    _record(tmp_path, 50, 50, 50)
    with pytest.raises(cmt.MountTimeoutRefused, match="not_a_root_file"):
        cmt.check_mount_timeout(tmp_path, owner_uid=UID + 1)
    (tmp_path / cmt.RECORD).chmod(0o666)
    with pytest.raises(cmt.MountTimeoutRefused, match="not_a_root_file"):
        cmt.check_mount_timeout(tmp_path, owner_uid=UID)


def test_the_health_check_raises_only_below_the_minimum_or_when_unreadable(tmp_path, monkeypatch):
    monkeypatch.setattr(cmt, "_OWNER", UID)
    monkeypatch.setattr(cmt.check_mount_timeout, "__kwdefaults__", {"owner_uid": UID})
    cmt.require_commissioning_mount_timeout(tmp_path)          # not configured
    _fstab(tmp_path, "300s")
    cmt.require_commissioning_mount_timeout(tmp_path)
    _fstab(tmp_path, "60s")
    with pytest.raises(cmt.MountTimeoutRefused):
        cmt.require_commissioning_mount_timeout(tmp_path)


def test_the_module_writes_nothing():
    source = (REPO / "runtime/src/azazel_nexus_runtime/commissioning_mount_timeout.py").read_text()
    code = source.split('"""', 2)[2]
    for word in ("O_WRONLY", "O_CREAT", "write(", "chmod", "unlink", "replace(", "subprocess"):
        assert word not in code, word


# -- the tool -----------------------------------------------------------------


def _show(start, active, state="active"):
    def show(*argv):
        if "UserspaceTimestampMonotonic" in argv:
            return {"UserspaceTimestampMonotonic": str(start)}
        return {"ActiveState": state, "ActiveEnterTimestampMonotonic": str(active)}
    return show


def test_the_unlock_is_the_time_from_userspace_start_to_the_device(tool):
    assert tool.unlock_seconds(_show(4_000_000, 59_500_000)) == 55.5
    assert tool.unlock_seconds(_show(4_000_000, 59_500_000, state="inactive")) is None
    assert tool.unlock_seconds(_show(4_000_000, 0)) is None
    assert tool.unlock_seconds(lambda *a: {}) is None


def _boot(tmp_path, n):
    path = tmp_path / f"boot_id-{n}"
    path.write_text(f"{n:08x}-0000-0000-0000-000000000000\n")
    return path


def test_three_recorded_boots_set_the_minimum(tool, tmp_path, monkeypatch, capsys):
    module = tool._load()
    monkeypatch.setattr(module, "_OWNER", UID)
    monkeypatch.setattr(module.read_measurements, "__kwdefaults__", {"owner_uid": UID})
    (tmp_path / cmt.COMMISSIONING_MOUNT.lstrip("/")).mkdir(parents=True)
    for n, seconds in enumerate((51.0, 60.0, 55.0)):
        assert tool.record(module, tmp_path, show=_show(1_000_000, 1_000_000 + int(seconds * 1e6)),
                           boot_id_path=_boot(tmp_path, n), is_mount=lambda p: True) == 0
    assert "minimum device timeout now 120 s" in capsys.readouterr().out
    assert len(module.read_measurements(tmp_path)) == 3
    # The same boot is not measured twice.
    assert tool.record(module, tmp_path, show=_show(1, 2), boot_id_path=_boot(tmp_path, 0),
                       is_mount=lambda p: True) == 1
    assert "boot_already_measured" in capsys.readouterr().out
    assert not list((tmp_path / "etc/azazel/commissioning").glob("*.tmp"))


def test_nothing_is_recorded_when_the_volume_is_locked(tool, tmp_path, capsys):
    module = tool._load()
    assert tool.record(module, tmp_path, show=_show(1, 2), boot_id_path=_boot(tmp_path, 0),
                       is_mount=lambda p: False) == 1
    assert "not mounted" in capsys.readouterr().out
    assert not (tmp_path / cmt.RECORD).exists()


def test_the_check_command_exits_by_the_finding(tmp_path):
    def run(root):
        return subprocess.run([sys.executable, "-IS", str(REPO / "tools/commissioning_mount_timeout.py"),
                               "check", str(root)], capture_output=True, text=True)
    result = run(tmp_path)
    assert result.returncode == 0 and "not_configured" in result.stdout
    # Owned by this account, not root: the installer's check refuses it.
    _fstab(tmp_path, "300s")
    result = run(tmp_path)
    assert (result.returncode == 0) is (UID == 0)
    assert "commissioning mount timeout:" in result.stdout


def test_the_installer_runs_the_check_before_it_writes_anything():
    script = (REPO / "packaging/install.sh").read_text(encoding="utf-8")
    check = script.index('tools/commissioning_mount_timeout.py" check')
    assert script.index("retired_residue_live.py") < check < script.index("$STAGER")
