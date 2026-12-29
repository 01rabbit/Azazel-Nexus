"""Packaging contract for the bootstrap systemd control directory."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGING = REPO_ROOT / "packaging"
TMPFILES_RULE = PACKAGING / "tmpfiles.d" / "azazel-nexus-bootstrap.conf"
EXPECTED_RULE = b"d /run/systemd/system.control :0755 :root :root - -\n"
_ENTRYPOINTS = (
    "az-activated", "az-commissiond", "az-observation-watch", "az-gateway-observation-watch",
    "az-auditd", "az-auditd-loop", "az-watchdog",
    "az-edge-probed", "az-edge-intaked", "az-incident-explaind",
    "az-mio-entryd", "az-mio-referenced", "az-knowledge-lited",
    "az-units-observe", "az-noc-observe", "az-ui", "az-opsd", "az-recommission-step",
    "az-mio-advised",
    "az-decoy", "az-decoy-shape", "az-wan-suricata", "az-decoy-evidence",
)


def _installer_python() -> str:
    if sys.version_info >= (3, 11):
        return sys.executable
    for name in ("python3.14", "python3.13", "python3.12", "python3.11"):
        candidate = shutil.which(name)
        if candidate:
            return candidate
    pytest.skip("the installer requires Python 3.11 or newer")


_DEBIAN_13_OS_RELEASE = (
    'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\n'
    'VERSION_ID="13"\nVERSION_CODENAME=trixie\nID=debian\n')


def pin_reviewed_install_profile(tools_dir: Path, scratch: Path) -> None:
    """Point the copied profile tool at a reviewed Debian 13 os-release.

    The installer reads /etc/os-release, so a test host of another release is
    refused before the branch under test. Only the copy's default path
    changes; the profile table and its acceptance rule are the product's."""
    fixed = scratch / "os-release"
    fixed.write_text(_DEBIAN_13_OS_RELEASE, encoding="utf-8")
    tool = tools_dir / "install_profile_fields.py"
    source = tool.read_text(encoding="utf-8")
    old = 'Path("/etc/os-release")'
    assert source.count(old) == 1
    tool.write_text(source.replace(old, f"Path({str(fixed)!r})"), encoding="utf-8")


def _copy_installer_tree(tmp_path: Path) -> Path:
    """Copy real installer inputs; replace only wrapper publication."""
    root = tmp_path / "installer-tree"
    shutil.copytree(PACKAGING, root / "packaging")
    (root / "tools").mkdir()
    for name in ("install_profile_fields.py", "stage_runtime_entrypoints.py",
                 "provision_mission_read.py", "purge_mio_profile_copies.py",
                 "retired_residue_live.py", "commissioning_mount_timeout.py"):
        shutil.copy2(REPO_ROOT / "tools" / name, root / "tools" / name)
    pin_reviewed_install_profile(root / "tools", tmp_path)
    shutil.copytree(REPO_ROOT / "src", root / "src")
    shutil.copytree(REPO_ROOT / "runtime" / "src", root / "runtime" / "src")
    fake_stager = root / "tools" / "stage_runtime_entrypoints.py"
    fake_stager.write_text(
        "import os\n"
        "from pathlib import Path\n"
        "dest = Path(os.environ['DESTDIR']) / 'usr/libexec/azazel'\n"
        "dest.mkdir(parents=True, exist_ok=True)\n"
        f"for name in {_ENTRYPOINTS!r}:\n"
        "    target = dest / name\n"
        "    target.write_text('#!/bin/sh\\nexit 0\\n', encoding='ascii')\n"
        "    target.chmod(0o755)\n",
        encoding="utf-8",
    )
    return root


def test_bootstrap_tmpfiles_rule_is_exact_and_does_not_clean_other_paths():
    raw = TMPFILES_RULE.read_bytes()

    directives = [line.strip() for line in raw.splitlines()
                  if line.strip() and not line.lstrip().startswith(b"#")]
    assert directives == [
        EXPECTED_RULE.strip(),
        b"d /run/azazel-nexus-bootstrap :0700 :root :root - -",
        b"d /etc/azazel/mio-profile 0700 root root - -",
        b"d /run/azazel-activation 0755 root root - -",
        b"d /run/azazel-observation 0755 azobserve azobserve - -",
        b"d /run/azazel-gateway-observation 0755 azgatewaywatch azgatewaywatch - -",
        b"d /run/azazel-gateway-observation/source 2750 azgatewaywatch azedgegateway - -",
        b"d /run/azazel-gateway-source-proof 2755 azgatewaycapture azgatewaycapture - -",
        b"d /run/azazel-recommission 2750 root azops - -",
    ]


def test_installer_respects_tmpfiles_override_precedence_without_starting_services():
    script = (PACKAGING / "install.sh").read_text()
    call = "systemd-tmpfiles --create azazel-nexus-bootstrap.conf"
    assert script.count(call) == 1
    assert script.index('systemctl mask --runtime "$unit"') < script.index(call)
    assert script.index(call) < script.index("systemctl enable azazel-activated.service")
    assert "systemd-tmpfiles --create /" not in script


def test_staged_install_copies_rule_without_running_tmpfiles(tmp_path):
    if not Path("/etc/os-release").is_file():
        pytest.skip("installer requires the host's os-release install profile")

    installer_root = _copy_installer_tree(tmp_path)
    destdir = tmp_path / "stage"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "systemd-tmpfiles-called"
    fake_tmpfiles = fake_bin / "systemd-tmpfiles"
    fake_tmpfiles.write_text(
        "#!/bin/sh\nprintf called > \"$TMPFILES_MARKER\"\n",
        encoding="utf-8",
    )
    fake_tmpfiles.chmod(0o755)

    env = os.environ.copy()
    env.update(
        {
            "DESTDIR": str(destdir),
            "PATH": f"{fake_bin}:/usr/sbin:/usr/bin:/bin:/sbin",
            "PYTHON": _installer_python(),
            "TMPFILES_MARKER": str(marker),
        }
    )
    result = subprocess.run(
        [
            "sh",
            str(installer_root / "packaging" / "install.sh"),
            "--without-accounts",
            "--without-service-manager",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    installed_rule = destdir / "usr/lib/tmpfiles.d/azazel-nexus-bootstrap.conf"
    assert installed_rule.read_bytes() == TMPFILES_RULE.read_bytes()
    assert not marker.exists(), "staged installation invoked systemd-tmpfiles"
    assert not list(destdir.rglob("azazel-knowledge-contextd.service"))
    installed_presets = list(destdir.rglob("99-azazel-nexus.preset"))
    assert len(installed_presets) == 1
    assert "azazel-knowledge-contextd" not in installed_presets[0].read_text()
    assert "SERVICE-MANAGER STAGE NOT EXECUTED" in result.stdout
    profile = destdir / "etc/azazel/mio-profile"
    assert profile.is_dir() and profile.stat().st_mode & 0o777 == 0o700
    assert list(profile.iterdir()) == []


def test_staged_install_stops_when_the_legacy_copy_purge_refuses(tmp_path):
    """A refused #244 purge exits non-zero before any unit file is written."""

    installer_root = _copy_installer_tree(tmp_path)
    destdir = tmp_path / "stage"
    profile = destdir / "etc/azazel/mio-profile"
    outside = tmp_path / "outside.json"
    outside.write_bytes(b'{"board_serial":"SYNTHETIC-SERIAL-0000"}')
    # A pre-populated destination is refused earlier. Exercise the purge
    # itself by introducing residue at the wrapper-staging boundary.
    stager = installer_root / "tools/stage_runtime_entrypoints.py"
    with stager.open("a", encoding="utf-8") as stream:
        stream.write(
            "\nprofile = Path(os.environ['DESTDIR']) / 'etc/azazel/mio-profile'\n"
            "profile.mkdir(parents=True, mode=0o700)\n"
            f"(profile / 'commissioning-proposal.json').symlink_to({str(outside)!r})\n"
            "(profile / 'commissioning-proposal.expected.json').write_bytes(b'synthetic')\n"
        )
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_tmpfiles = fake_bin / "systemd-tmpfiles"
    fake_tmpfiles.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_tmpfiles.chmod(0o755)
    env = os.environ.copy()
    env.update({
        "DESTDIR": str(destdir),
        "PATH": f"{fake_bin}:/usr/sbin:/usr/bin:/bin:/sbin",
        "PYTHON": _installer_python(),
    })
    result = subprocess.run(
        ["sh", str(installer_root / "packaging" / "install.sh"),
         "--without-accounts", "--without-service-manager"],
        env=env, capture_output=True, text=True, timeout=60,
    )

    assert result.returncode != 0
    assert "refusing to remove legacy M.I.O. proposal copies" in result.stderr
    assert "SYNTHETIC" not in result.stdout + result.stderr
    # Nothing was removed and the symlink target was never touched.
    assert outside.read_bytes() == b'{"board_serial":"SYNTHETIC-SERIAL-0000"}'
    assert (profile / "commissioning-proposal.json").is_symlink()
    assert (profile / "commissioning-proposal.expected.json").read_bytes() == b"synthetic"
    # The install stopped before units and the tmpfiles rule were written.
    assert not list(destdir.rglob("azazel-mio-entryd.service"))
    assert not (destdir / "usr/lib/tmpfiles.d/azazel-nexus-bootstrap.conf").exists()


def _staged_install(tmp_path: Path, installer_root: Path, **extra_env: str):
    destdir = tmp_path / "stage"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir(exist_ok=True)
    fake_tmpfiles = fake_bin / "systemd-tmpfiles"
    fake_tmpfiles.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_tmpfiles.chmod(0o755)
    env = os.environ.copy()
    env.pop("AZAZEL_BUILD_COMMIT", None)
    env.update({
        "DESTDIR": str(destdir),
        "PATH": f"{fake_bin}:/usr/sbin:/usr/bin:/bin:/sbin",
        "PYTHON": _installer_python(),
        **extra_env,
    })
    result = subprocess.run(
        ["sh", str(installer_root / "packaging" / "install.sh"),
         "--without-accounts", "--without-service-manager"],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return destdir / "usr/share/azazel/build-commit", result


def test_the_archive_commit_is_stamped_for_the_probe(tmp_path):
    """`git archive` fills packaging/build-commit; the installer copies it."""
    if not Path("/etc/os-release").is_file():
        pytest.skip("installer requires the host's os-release install profile")
    installer_root = _copy_installer_tree(tmp_path)
    commit = "0123456789abcdef" * 2 + "01234567"
    (installer_root / "packaging" / "build-commit").write_text(commit + "\n")

    stamp, _ = _staged_install(tmp_path, installer_root)

    assert stamp.read_text() == commit + "\n"
    assert stamp.stat().st_mode & 0o777 == 0o644


def test_an_unknown_commit_removes_an_older_stamp(tmp_path):
    """A checkout (unsubstituted placeholder) never leaves a stale commit."""
    if not Path("/etc/os-release").is_file():
        pytest.skip("installer requires the host's os-release install profile")
    installer_root = _copy_installer_tree(tmp_path)
    assert (installer_root / "packaging" / "build-commit").read_text().startswith("$Format")
    # Simulate a stale stamp produced during staging, not a second install.
    stager = installer_root / "tools/stage_runtime_entrypoints.py"
    with stager.open("a", encoding="utf-8") as stream:
        stream.write(
            "\nstale = Path(os.environ['DESTDIR']) / 'usr/share/azazel/build-commit'\n"
            "stale.parent.mkdir(parents=True)\n"
            "stale.write_text('a' * 40 + '\\n')\n"
        )

    stamp, result = _staged_install(tmp_path, installer_root)

    assert not stamp.exists()
    assert "build commit unknown" in result.stderr


def test_the_override_wins_and_a_malformed_value_is_refused(tmp_path):
    if not Path("/etc/os-release").is_file():
        pytest.skip("installer requires the host's os-release install profile")
    installer_root = _copy_installer_tree(tmp_path)

    stamp, _ = _staged_install(tmp_path, installer_root, AZAZEL_BUILD_COMMIT="b" * 64)
    assert stamp.read_text() == "b" * 64 + "\n"

    second = tmp_path / "malformed"
    second.mkdir()
    stamp, result = _staged_install(second, installer_root, AZAZEL_BUILD_COMMIT="B" * 40)
    assert not stamp.exists()
    assert "build commit unknown" in result.stderr


def test_the_placeholder_is_substituted_by_git_archive():
    assert (PACKAGING / "build-commit").read_text() == "$Format:%H$\n"
    attributes = (REPO_ROOT / ".gitattributes").read_text().splitlines()
    assert "packaging/build-commit export-subst" in attributes
