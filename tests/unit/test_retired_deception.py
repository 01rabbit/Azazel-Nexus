"""A host that still carries a pre-first-light Deception Lite install is refused.

Deception Lite was removed on 2026-12-02. This build installs and grants none
of it, so what an older build left on a host would be outside the product's
control. `retired_deception.residue` finds it; `packaging/install.sh` refuses
to install over it and the activation pass reports the node unhealthy, so
nothing is granted until the operator has retired it. Nothing is ever removed
automatically, and the decoy's evidence is never residue.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from azazel_nexus.activation import CORE_UNITS, UnitState
from azazel_nexus_runtime import activation_health, retired_deception
from azazel_nexus_runtime.activation_health import collect_node_health
from azazel_nexus_runtime.retired_deception import LEGACY_UNITS, main, require_none, residue

REPO = Path(__file__).resolve().parents[2]


def _touch(root: Path, relative: str, *, directory: bool = False) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if directory:
        path.mkdir()
    else:
        path.write_text("x\n", encoding="utf-8")


def test_a_clean_root_has_no_residue(tmp_path):
    assert residue(tmp_path) == ()
    require_none(tmp_path)
    assert main([str(tmp_path)]) == 0


@pytest.mark.parametrize("relative", [
    *(f"{directory}/{unit}" for directory in ("usr/lib/systemd/system", "etc/systemd/system",
                                              "run/systemd/system", "lib/systemd/system")
      for unit in LEGACY_UNITS),
    "usr/libexec/azazel/az-decoy-netd",
    "usr/libexec/azazel/az-decoyd",
    "etc/apparmor.d/azazel-decoy-nsd",
    "etc/apparmor.d/azazel-decoy-netd",
    "etc/apparmor.d/azazel-decoy-verify",
    "etc/apparmor.d/azazel-decoyd",
    "run/netns/azazel-decoy",
    "sys/class/net/az-decoy-host0",
    "run/azazel-activation/granted/azazel-decoyd.service",
])
def test_each_file_an_older_build_left_is_found(tmp_path, relative):
    _touch(tmp_path, relative)
    assert residue(tmp_path) == (relative,)
    with pytest.raises(RuntimeError):
        require_none(tmp_path)


@pytest.mark.parametrize("relative", ["var/lib/azazel/decoy", "var/lib/azazel/run/decoy-intake",
                                      "etc/systemd/system/azazel-decoyd.service.d"])
def test_each_directory_an_older_build_left_is_found(tmp_path, relative):
    _touch(tmp_path, relative, directory=True)
    assert residue(tmp_path) == (relative,)


def test_a_dangling_mask_link_is_found(tmp_path):
    """`systemctl mask` leaves a link to /dev/null; the unit file may be gone."""
    link = tmp_path / "etc/systemd/system/azazel-decoy-nsd.service"
    link.parent.mkdir(parents=True)
    link.symlink_to(tmp_path / "does-not-exist")
    assert residue(tmp_path) == ("etc/systemd/system/azazel-decoy-nsd.service",)


def test_the_account_and_a_loaded_profile_are_found(tmp_path):
    _touch(tmp_path, "etc/passwd")
    (tmp_path / "etc/passwd").write_text(
        "root:x:0:0::/root:/bin/sh\nazdecoy:x:990:990::/nonexistent:/usr/sbin/nologin\n")
    _touch(tmp_path, "sys/kernel/security/apparmor/profiles")
    (tmp_path / "sys/kernel/security/apparmor/profiles").write_text(
        "/usr/bin/man (enforce)\nazazel-decoy-nsd (enforce)\n")
    assert residue(tmp_path) == ("account:azdecoy", "sys/kernel/security/apparmor/profiles:azazel-decoy")


def test_unrelated_accounts_and_profiles_are_not_residue(tmp_path):
    _touch(tmp_path, "etc/passwd")
    (tmp_path / "etc/passwd").write_text("azdecoyx:x:1:1::/:/bin/false\nazedge:x:2:2::/:/bin/false\n")
    _touch(tmp_path, "sys/kernel/security/apparmor/profiles")
    (tmp_path / "sys/kernel/security/apparmor/profiles").write_text("/usr/bin/man (enforce)\n")
    _touch(tmp_path, "run/azazel-activation/granted/azazel-edge-core.service")
    assert residue(tmp_path) == ()


def test_the_decoys_evidence_is_kept_and_never_residue(tmp_path):
    """Audit evidence from the old build stays where it was, and does not block."""
    _touch(tmp_path, "var/lib/azazel/edge-intake/decoy-evidence/2026-10-20.jsonl")
    _touch(tmp_path, "var/lib/azazel/edge-intake/decoy-refusals.jsonl")
    before = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    assert residue(tmp_path) == ()
    assert sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*")) == before


def test_detection_changes_nothing(tmp_path):
    for relative in ("usr/lib/systemd/system/azazel-decoyd.service",
                     "etc/apparmor.d/azazel-decoyd", "run/netns/azazel-decoy"):
        _touch(tmp_path, relative)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert len(residue(tmp_path)) == 3
    assert main([str(tmp_path)]) == 1
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before


def test_the_labels_are_fixed_and_carry_nothing_from_the_host(tmp_path):
    _touch(tmp_path, "etc/passwd")
    (tmp_path / "etc/passwd").write_text("azdecoy:x:990:990:private comment:/home/secret:/bin/sh\n")
    assert residue(tmp_path) == ("account:azdecoy",)


def test_main_prints_each_label_and_refuses(tmp_path, capsys):
    _touch(tmp_path, "usr/libexec/azazel/az-decoyd")
    assert main([str(tmp_path)]) == 1
    assert capsys.readouterr().out.splitlines() == ["usr/libexec/azazel/az-decoyd"]
    assert main(["a", "b"]) == 2


def test_the_module_runs_as_a_script_with_the_standard_library_only(tmp_path):
    """install.sh runs it with `-IS`, before anything is installed."""
    _touch(tmp_path, "run/netns/azazel-decoy")
    script = REPO / "runtime/src/azazel_nexus_runtime/retired_deception.py"
    result = subprocess.run([sys.executable, "-IS", str(script), str(tmp_path)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 1
    assert result.stdout.splitlines() == ["run/netns/azazel-decoy"]


# -- the activation pass: the node is not healthy -----------------------------


def _health(root):
    from test_runtime_activation_health import _probes
    probes, _ = _probes(retired_deception=lambda: require_none(root))
    return probes


def test_residue_makes_the_node_unhealthy(tmp_path, monkeypatch):
    from azazel_nexus.audit import AuditLedger
    from test_runtime_activation_health import POLICY

    monkeypatch.setattr(activation_health, "_OWNER", os.getuid())
    ledger = AuditLedger(tmp_path / "activation.jsonl", private=True)
    host = tmp_path / "host"
    host.mkdir()
    healthy, findings = collect_node_health(policy=POLICY, ledger=ledger, probes=_health(host))
    assert healthy is True and dict(findings)["retired_deception"] == "ok"
    _touch(host, "etc/systemd/system/azazel-decoyd.service")
    healthy, findings = collect_node_health(policy=POLICY, ledger=ledger, probes=_health(host))
    assert healthy is False and dict(findings)["retired_deception"] == "failed"


def test_the_production_probe_is_the_residue_check():
    assert activation_health.PRODUCTION_PROBES.retired_deception is retired_deception.require_none


def test_a_pass_on_a_host_with_residue_grants_nothing(tmp_path, monkeypatch):
    """The whole pass: every governed unit masked, no marker, nothing raised."""
    from azazel_nexus_runtime import activated, activation_markers
    from test_runtime_activation_pass import SCOPE, World, _assert_refused, _owned_by_the_test

    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid())
    monkeypatch.setattr(activated, "_collect_input_status", lambda _root: {})
    monkeypatch.setattr(activation_health, "_OWNER", os.getuid())
    _owned_by_the_test(monkeypatch)
    world = World(tmp_path / "node")
    host = tmp_path / "host"
    host.mkdir()

    def health(policy, ledger):
        return collect_node_health(policy=policy, ledger=ledger, probes=_health(host))

    outcome = world.run(health=health)
    assert sorted(outcome.granted) == list(SCOPE)

    _touch(host, "usr/lib/systemd/system/azazel-decoy-nsd.service")
    world2 = World(tmp_path / "node2")
    _assert_refused(world2, world2.run(health=health), ["node_health"])
    assert all(world2.manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS)


# -- install.sh refuses before it writes anything ------------------------------


def _copied_installer(tmp_path):
    root = tmp_path / "copied"
    shutil.copytree(REPO / "packaging", root / "packaging")
    tools = root / "tools"
    tools.mkdir()
    (tools / "install_profile_fields.py").write_text(
        "import sys\n"
        "field = sys.argv[sys.argv.index('--field') + 1]\n"
        "values = {\n"
        " 'profile_id': 'debian-13-systemd-installer-v1',\n"
        " 'unit_directory': '/usr/lib/systemd/system',\n"
        " 'preset_directory': '/usr/lib/systemd/system-preset',\n"
        " 'libexec_directory': '/usr/libexec/azazel',\n"
        " 'service_manager': 'systemd', 'required_tools': '',\n"
        " 'platform': 'amd64 deployment-baseline',\n"
        "}\nprint(values[field])\n",
        encoding="utf-8",
    )
    # A stager that would write, so that a refusal before it is visible.
    (tools / "stage_runtime_entrypoints.py").write_text(
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['DESTDIR'], 'STAGER-RAN').write_text('ran')\n",
        encoding="utf-8",
    )
    shutil.copytree(REPO / "runtime", root / "runtime",
                    ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "build"))
    return root


def _install(root, destdir):
    return subprocess.run(
        ["sh", str(root / "packaging" / "install.sh"),
         "--without-accounts", "--without-service-manager"],
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "PYTHON": sys.executable,
             "DESTDIR": str(destdir), "LANG": "C.UTF-8"},
        capture_output=True, text=True, timeout=60,
    )


def test_install_refuses_a_host_with_residue_and_changes_nothing(tmp_path):
    root = _copied_installer(tmp_path)
    destdir = tmp_path / "image"
    _touch(destdir, "etc/systemd/system/azazel-decoyd.service")
    _touch(destdir, "var/lib/azazel/edge-intake/decoy-refusals.jsonl")
    before = sorted(p.relative_to(destdir) for p in destdir.rglob("*"))
    result = _install(root, destdir)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "retired Deception Lite install" in result.stderr
    assert "etc/systemd/system/azazel-decoyd.service" in result.stderr
    assert "decoy-refusals" not in result.stderr
    assert "Nothing was changed." in result.stderr
    assert sorted(p.relative_to(destdir) for p in destdir.rglob("*")) == before
    assert not (destdir / "STAGER-RAN").exists()


def test_install_proceeds_past_the_check_on_a_clean_host(tmp_path):
    """The check is not what stops a clean staging run (the stager runs next)."""
    root = _copied_installer(tmp_path)
    destdir = tmp_path / "image"
    destdir.mkdir()
    result = _install(root, destdir)
    assert "retired Deception Lite install" not in result.stderr
    assert (destdir / "STAGER-RAN").exists()
