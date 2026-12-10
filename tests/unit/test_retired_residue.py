"""A host that still carries a removed component from an older build is refused.

Deception Lite (ADR-0012) and the Knowledge Context broker, its observation
service and the activation recheck (ADR-0013) were removed on 2026-12-02.
This build installs and grants none of them, so what an older build left on
a host would be outside the product's control. `retired_residue.residue`
finds it; `packaging/install.sh` refuses to install over it and the
activation pass reports the node unhealthy, so nothing is granted until the
operator has retired it. Nothing is ever removed automatically, and audit
evidence (the decoy's evidence, the broker's and observation service's
ledgers) is never residue.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from azazel_nexus.activation import CORE_UNITS, UnitState
from azazel_nexus_runtime import activation_health, retired_residue
from azazel_nexus_runtime.activation_health import collect_node_health
from azazel_nexus_runtime.retired_residue import (
    COMPONENTS, DECEPTION, KNOWLEDGE_CONTEXT, LEGACY_UNITS, MODEL_PATH, REMOTE_INFERENCE, main,
    require_no_deception, require_no_knowledge_context, require_no_model_path,
    require_no_remote_inference,
    require_none, residue,
)
from tools import retired_residue_live
from tools.retired_residue_live import LiveTools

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
    script = REPO / "runtime/src/azazel_nexus_runtime/retired_residue.py"
    result = subprocess.run([sys.executable, "-IS", str(script), str(tmp_path)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 1
    assert result.stdout.splitlines() == ["run/netns/azazel-decoy"]


# -- what cannot be examined refuses like a finding --------------------------


def _deny(monkeypatch, name, target):
    """Make one syscall fail with EACCES for paths ending in `target` (the
    tests run as root, where a mode bit alone would not refuse)."""
    original = getattr(os, name) if name != "open" else open

    def denied(path, *args, **kwargs):
        if str(path).endswith(target):
            raise PermissionError(13, "Permission denied", str(path))
        return original(path, *args, **kwargs)

    if name == "open":
        monkeypatch.setattr("builtins.open", denied)
    else:
        monkeypatch.setattr(retired_residue.os, name, denied)


@pytest.mark.parametrize("call, target, label", [
    ("lstat", "usr/lib/systemd/system/azazel-decoyd.service",
     "usr/lib/systemd/system/azazel-decoyd.service:unverifiable"),
    ("lstat", "run/netns/azazel-decoy", "run/netns/azazel-decoy:unverifiable"),
    ("lstat", "system.slice/azazel-decoyd.service", "running:azazel-decoyd.service:unverifiable"),
    ("listdir", "run/azazel-activation/granted", "run/azazel-activation/granted:unverifiable"),
    ("open", "etc/passwd", "account:azdecoy:unverifiable"),
    ("open", "apparmor/profiles", "sys/kernel/security/apparmor/profiles:azazel-decoy:unverifiable"),
    ("lstat", "etc/nftables.conf", "firewall-config:etc/nftables.conf:unverifiable"),
], ids=["unit", "netns", "cgroup", "markers", "passwd", "profiles", "firewall"])
def test_a_location_that_cannot_be_examined_is_refused(tmp_path, monkeypatch, call, target, label):
    """Only ENOENT and ENOTDIR mean absent; EACCES and the rest refuse."""
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/passwd").write_text("root:x:0:0::/root:/bin/sh\n")
    (tmp_path / "sys/kernel/security/apparmor").mkdir(parents=True)
    (tmp_path / "sys/kernel/security/apparmor/profiles").write_text("/usr/bin/man (enforce)\n")
    (tmp_path / "run/azazel-activation/granted").mkdir(parents=True)
    _deny(monkeypatch, call, target)
    found = residue(tmp_path)
    assert label in found, found
    with pytest.raises(RuntimeError):
        require_none(tmp_path)


def test_a_path_through_a_regular_file_is_absent_not_unverifiable(tmp_path):
    """ENOTDIR: `run` is a file, so nothing can be below it."""
    (tmp_path / "run").write_text("x")
    assert residue(tmp_path) == ()


def test_an_oversized_passwd_is_unverifiable(tmp_path, monkeypatch):
    monkeypatch.setattr(retired_residue, "_READ_LIMIT", 8)
    _touch(tmp_path, "etc/passwd")
    (tmp_path / "etc/passwd").write_text("root:x:0:0::/root:/bin/sh\n")
    assert residue(tmp_path) == tuple(sorted(
        f"account:{name}:unverifiable"
        for component in COMPONENTS for name in component.accounts))


# -- running units and the firewall, from files ------------------------------


@pytest.mark.parametrize("unit", [u for u in LEGACY_UNITS if u.endswith(".service")])
def test_a_running_legacy_service_is_found_by_its_cgroup(tmp_path, unit):
    """A unit keeps running after its file is deleted, until it is stopped."""
    (tmp_path / "sys/fs/cgroup/system.slice" / unit).mkdir(parents=True)
    assert residue(tmp_path) == (f"running:{unit}",)


@pytest.mark.parametrize("relative", ["etc/nftables.conf", "etc/iptables/rules.v4"])
def test_a_firewall_configuration_that_would_load_the_table_is_found(tmp_path, relative):
    _touch(tmp_path, relative)
    (tmp_path / relative).write_text("table inet azazel_decoy {\n}\n")
    assert residue(tmp_path) == (f"firewall-config:{relative}",)


def test_a_firewall_directory_is_read_file_by_file(tmp_path):
    _touch(tmp_path, "etc/nftables.d/10-other.nft")
    (tmp_path / "etc/nftables.d/10-other.nft").write_text("table inet filter {}\n")
    assert residue(tmp_path) == ()
    _touch(tmp_path, "etc/nftables.d/90-decoy.nft")
    (tmp_path / "etc/nftables.d/90-decoy.nft").write_text("table inet azazel_decoy {}\n")
    assert residue(tmp_path) == ("firewall-config:etc/nftables.d",)


def test_an_unrelated_firewall_configuration_is_not_residue(tmp_path):
    _touch(tmp_path, "etc/nftables.conf")
    (tmp_path / "etc/nftables.conf").write_text("flush ruleset\ntable inet filter {}\n")
    assert residue(tmp_path) == ()


# -- the installer's live checks: systemd and the kernel ruleset ------------


def _tool(tmp_path, name, stdout="", status=0):
    script = tmp_path / "tools" / name
    script.parent.mkdir(exist_ok=True)
    script.write_text(f"#!/bin/sh\ncat <<'EOF'\n{stdout}EOF\nexit {status}\n")
    script.chmod(0o755)
    return (str(script),)


def _show(**states):
    """`systemctl show` for every legacy unit; `states` overrides by unit."""
    blocks = []
    for unit in LEGACY_UNITS:
        load, active = states.get(unit, ("not-found", "inactive"))
        blocks.append(f"Id={unit}\nLoadState={load}\nActiveState={active}\n")
    return "\n".join(blocks)


def _live_tools(tmp_path, *, show=None, tables="", systemctl_status=0, nft_status=0):
    return LiveTools(
        systemctl=_tool(tmp_path, "systemctl", _show() if show is None else show,
                        systemctl_status),
        nft=_tool(tmp_path, "nft", tables, nft_status))


def test_live_checks_pass_on_a_clean_running_host(tmp_path):
    host = tmp_path / "host"
    host.mkdir()
    tools = _live_tools(tmp_path, tables="table inet filter\ntable ip nat\n")
    assert retired_residue_live.residue(host, live=tools) == ()


@pytest.mark.parametrize("states, label", [
    ({"azazel-decoyd.service": ("loaded", "inactive")}, "loaded:azazel-decoyd.service"),
    ({"azazel-decoyd.service": ("not-found", "active")}, "active:azazel-decoyd.service"),
    ({"azazel-decoy-verify.timer": ("masked", "inactive")}, "loaded:azazel-decoy-verify.timer"),
    ({"azazel-decoy-netd.service": ("not-found", "deactivating")},
     "active:azazel-decoy-netd.service"),
], ids=["loaded", "running-without-file", "masked", "stopping"])
def test_a_unit_systemd_still_holds_is_found(tmp_path, states, label):
    host = tmp_path / "host"
    host.mkdir()
    assert label in retired_residue_live.residue(host, live=_live_tools(tmp_path, show=_show(**states)))


def test_the_old_table_in_the_kernel_is_found(tmp_path):
    host = tmp_path / "host"
    host.mkdir()
    tools = _live_tools(tmp_path, tables="table inet filter\ntable inet azazel_decoy\n")
    assert retired_residue_live.residue(host, live=tools) == ("nft:table inet azazel_decoy",)


def test_a_similar_table_name_is_not_the_old_table(tmp_path):
    host = tmp_path / "host"
    host.mkdir()
    tools = _live_tools(tmp_path, tables="table inet azazel_decoy2\ntable ip azazel_decoy\n")
    assert retired_residue_live.residue(host, live=tools) == ()


@pytest.mark.parametrize("prior", [True, False], ids=["prior-state", "no-prior-state"])
@pytest.mark.parametrize("which", ["systemctl", "nft"])
@pytest.mark.parametrize("failure", ["exits-nonzero", "absent", "relative-path"])
def test_a_host_that_cannot_answer_is_refused_whatever_it_has_left(tmp_path, which, failure,
                                                                   prior):
    """Whether a host once ran an older build cannot be told from what is
    left on it, so a missing answer refuses on every host, with or without
    an Azazel state directory."""
    host = tmp_path / "host"
    host.mkdir()
    if prior:
        (host / "var/lib/azazel").mkdir(parents=True)
    tools = _live_tools(tmp_path)
    broken = {"exits-nonzero": _tool(tmp_path, which + "-broken", "", 1),
              "absent": (str(tmp_path / "no-such-tool"),),
              "relative-path": (which,)}[failure]
    tools = LiveTools(systemctl=broken if which == "systemctl" else tools.systemctl,
                      nft=broken if which == "nft" else tools.nft)
    assert retired_residue_live.residue(host, live=tools) == (
        f"{'systemd' if which == 'systemctl' else 'nft'}:unverifiable",)


def _blocks(*blocks):
    return "\n".join("".join(f"{key}={value}\n" for key, value in block) for block in blocks)


def _complete(**override):
    out = []
    for unit in LEGACY_UNITS:
        out.append(override.get(unit, (("Id", unit), ("LoadState", "not-found"),
                                       ("ActiveState", "inactive"))))
    return out


_FIRST = LEGACY_UNITS[0]


@pytest.mark.parametrize("show", [
    "",
    _blocks(*_complete()[:-1]),
    _blocks(*_complete(), _complete()[0]),
    _blocks(*_complete(**{_FIRST: (("Id", _FIRST), ("LoadState", "not-found"))})),
    _blocks(*_complete(**{_FIRST: (("Id", _FIRST), ("LoadState", "not-found"),
                                  ("LoadState", "not-found"), ("ActiveState", "inactive"))})),
    _blocks(*_complete(**{_FIRST: (("Id", _FIRST), ("LoadState", "unknown-state"),
                                  ("ActiveState", "inactive"))})),
    _blocks(*_complete(**{_FIRST: (("Id", _FIRST), ("LoadState", "not-found"),
                                  ("ActiveState", ""))})),
    _blocks(*_complete(**{_FIRST: (("Id", "other.service"), ("LoadState", "not-found"),
                                  ("ActiveState", "inactive"))})),
    _blocks(*_complete(**{_FIRST: (("Id", _FIRST), ("LoadState", "not-found"),
                                  ("ActiveState", "inactive"), ("SubState", "dead"))})),
    _blocks(*_complete()) + "garbage without equals\n",
], ids=["empty", "missing-unit", "duplicate-unit", "missing-property", "duplicate-property",
        "unknown-load-state", "empty-active-state", "foreign-unit", "extra-property",
        "malformed-line"])
def test_an_incomplete_or_malformed_systemd_answer_is_refused(tmp_path, show):
    """Exit status 0 is not an answer: every legacy unit, each property once,
    each value one systemd defines."""
    host = tmp_path / "host"
    host.mkdir()
    assert retired_residue_live.residue(host, live=_live_tools(tmp_path, show=show)) == (
        "systemd:unverifiable",)


def test_the_complete_answer_in_any_property_order_is_accepted(tmp_path):
    host = tmp_path / "host"
    host.mkdir()
    reordered = [tuple(reversed(block)) for block in _complete()]
    assert retired_residue_live.residue(
        host, live=_live_tools(tmp_path, show=_blocks(*reordered))) == ()


@pytest.mark.parametrize("tables", ["table inet\n", "chain inet filter input\n",
                                    "table inet filter extra\n"],
                         ids=["short", "not-a-table", "long"])
def test_a_malformed_nft_answer_is_refused(tmp_path, tables):
    host = tmp_path / "host"
    host.mkdir()
    assert retired_residue_live.residue(host, live=_live_tools(tmp_path, tables=tables)) == (
        "nft:unverifiable",)


def test_live_checks_are_only_for_the_installer_on_root():
    assert retired_residue_live.main(["--live", "/somewhere/else"]) == 2


def test_the_live_tool_includes_every_file_finding(tmp_path):
    _touch(tmp_path, "run/netns/azazel-decoy")
    assert retired_residue_live.residue(tmp_path) == ("run/netns/azazel-decoy",)


def test_the_live_tool_runs_as_a_script_with_the_standard_library_only(tmp_path):
    """install.sh runs it with `-IS`, before the runtime is installed."""
    _touch(tmp_path, "run/netns/azazel-decoy")
    result = subprocess.run([sys.executable, "-IS", str(REPO / "tools/retired_residue_live.py"),
                             str(tmp_path)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 1
    assert result.stdout.splitlines() == ["run/netns/azazel-decoy"]


def test_the_runtime_module_starts_nothing():
    """The live answers are the installer's; the runtime imports no way to run a tool."""
    source = (REPO / "runtime/src/azazel_nexus_runtime/retired_residue.py").read_text()
    assert "subprocess" not in source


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


def test_the_production_probes_are_the_residue_checks():
    probes = activation_health.PRODUCTION_PROBES
    assert probes.retired_deception is require_no_deception
    assert probes.retired_knowledge_context is require_no_knowledge_context
    assert probes.retired_remote_inference is require_no_remote_inference
    assert probes.retired_model_path is require_no_model_path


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
    shutil.copy(REPO / "tools/retired_residue_live.py", tools)
    shutil.copy(REPO / "tools/commissioning_mount_timeout.py", tools)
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
    assert "retired component" in result.stderr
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
    assert "retired component" not in result.stderr
    assert (destdir / "STAGER-RAN").exists()


# -- the Knowledge Context broker, its observation service and the recheck (ADR-0013) --


@pytest.mark.parametrize("relative", [
    *(f"{directory}/{name}" for directory in ("usr/lib/systemd/system", "etc/systemd/system",
                                              "run/systemd/system", "lib/systemd/system")
      for unit in KNOWLEDGE_CONTEXT.units for name in (unit, unit + ".d")),
    "usr/libexec/azazel/az-knowledge-contextd",
    "usr/libexec/azazel/az-mio-contextobsd",
    "usr/libexec/azazel/az-activation-recheck",
    "run/azazel-activation/granted/azazel-knowledge-contextd.service",
    "run/azazel-activation/granted/azazel-mio-contextobsd.service",
])
def test_each_knowledge_context_file_an_older_build_left_is_found(tmp_path, relative):
    _touch(tmp_path, relative)
    assert residue(tmp_path) == (relative,)
    with pytest.raises(RuntimeError):
        require_no_knowledge_context(tmp_path)
    require_no_deception(tmp_path)  # each check refuses only its own component


@pytest.mark.parametrize("relative", ["etc/azazel/knowledge-context",
                                      "var/lib/azazel/run/knowledge-context",
                                      "var/lib/azazel/run/mio-contextobs"])
def test_each_knowledge_context_directory_an_older_build_left_is_found(tmp_path, relative):
    _touch(tmp_path, relative, directory=True)
    assert residue(tmp_path) == (relative,)


def test_the_broker_accounts_and_groups_are_found(tmp_path):
    _touch(tmp_path, "etc/passwd")
    (tmp_path / "etc/passwd").write_text(
        "root:x:0:0::/root:/bin/sh\n"
        "azknowledgeegress:x:991:991::/nonexistent:/usr/sbin/nologin\n"
        "azmioctx:x:992:992::/nonexistent:/usr/sbin/nologin\n")
    _touch(tmp_path, "etc/group")
    (tmp_path / "etc/group").write_text(
        "root:x:0:\nazknowledgeegress:x:991:\nazmioctx:x:992:\n"
        "azknowledge-context-client:x:993:azmioctx\nazmio-contextobs:x:994:azmioentry\n"
        "azazel-operator:x:995:azmioentry\n")
    assert residue(tmp_path) == (
        "account:azknowledgeegress", "account:azmioctx",
        "group:azknowledge-context-client", "group:azknowledgeegress",
        "group:azmio-contextobs", "group:azmioctx")


def test_a_group_database_that_cannot_be_read_refuses(tmp_path, monkeypatch):
    _touch(tmp_path, "etc/group")
    _deny(monkeypatch, "open", "etc/group")
    found = residue(tmp_path)
    assert "group:azmio-contextobs:unverifiable" in found
    with pytest.raises(RuntimeError):
        require_no_knowledge_context(tmp_path)


@pytest.mark.parametrize("unit", [u for u in KNOWLEDGE_CONTEXT.units if u.endswith(".service")])
def test_a_running_knowledge_context_service_is_found_by_its_cgroup(tmp_path, unit):
    (tmp_path / "sys/fs/cgroup/system.slice" / unit).mkdir(parents=True)
    assert residue(tmp_path) == (f"running:{unit}",)


def test_the_broker_and_observation_ledgers_are_kept_and_never_residue(tmp_path):
    """Audit evidence from the old build stays where it was, and does not block."""
    _touch(tmp_path, "var/lib/azazel/state/knowledge-context/audit.jsonl")
    _touch(tmp_path, "var/lib/azazel/state/mio-contextobs/audit.jsonl")
    before = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    assert residue(tmp_path) == ()
    require_none(tmp_path)
    assert sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*")) == before


@pytest.mark.parametrize("states, label", [
    ({"azazel-knowledge-contextd.service": ("loaded", "active")},
     "active:azazel-knowledge-contextd.service"),
    ({"azazel-activation-recheck.timer": ("loaded", "active")},
     "loaded:azazel-activation-recheck.timer"),
    ({"azazel-mio-contextobsd.service": ("not-found", "active")},
     "active:azazel-mio-contextobsd.service"),
], ids=["broker-running", "recheck-timer-loaded", "observer-running-without-file"])
def test_a_knowledge_context_unit_systemd_still_holds_is_found(tmp_path, states, label):
    host = tmp_path / "host"
    host.mkdir()
    found = retired_residue_live.residue(host, live=_live_tools(tmp_path, show=_show(**states)))
    assert label in found


def test_knowledge_context_residue_makes_only_its_check_fail(tmp_path, monkeypatch):
    from azazel_nexus.audit import AuditLedger
    from test_runtime_activation_health import POLICY, _probes

    monkeypatch.setattr(activation_health, "_OWNER", os.getuid())
    ledger = AuditLedger(tmp_path / "activation.jsonl", private=True)
    host = tmp_path / "host"
    host.mkdir()
    probes, _ = _probes(retired_deception=lambda: require_no_deception(host),
                        retired_knowledge_context=lambda: require_no_knowledge_context(host))
    _touch(host, "usr/lib/systemd/system/azazel-activation-recheck.timer")
    healthy, findings = collect_node_health(policy=POLICY, ledger=ledger, probes=probes)
    findings = dict(findings)
    assert healthy is False
    assert (findings["retired_knowledge_context"], findings["retired_deception"]) == (
        "failed", "ok")


def test_a_pass_on_a_host_with_knowledge_context_residue_grants_nothing(tmp_path, monkeypatch):
    from azazel_nexus_runtime import activated, activation_markers
    from test_runtime_activation_health import _probes
    from test_runtime_activation_pass import SCOPE, World, _assert_refused, _owned_by_the_test

    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid())
    monkeypatch.setattr(activated, "_collect_input_status", lambda _root: {})
    monkeypatch.setattr(activation_health, "_OWNER", os.getuid())
    _owned_by_the_test(monkeypatch)
    host = tmp_path / "host"
    host.mkdir()

    def health(policy, ledger):
        probes, _ = _probes(retired_knowledge_context=lambda: require_no_knowledge_context(host))
        return collect_node_health(policy=policy, ledger=ledger, probes=probes)

    world = World(tmp_path / "node")
    assert sorted(world.run(health=health).granted) == list(SCOPE)
    _touch(host, "usr/libexec/azazel/az-knowledge-contextd")
    world2 = World(tmp_path / "node2")
    _assert_refused(world2, world2.run(health=health), ["node_health"])
    assert all(world2.manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS)
    assert world2.markers() is None


def test_install_refuses_knowledge_context_residue_and_keeps_its_ledgers(tmp_path):
    root = _copied_installer(tmp_path)
    destdir = tmp_path / "image"
    _touch(destdir, "usr/lib/systemd/system/azazel-activation-recheck.timer")
    _touch(destdir, "usr/libexec/azazel/az-knowledge-contextd")
    _touch(destdir, "var/lib/azazel/state/knowledge-context/audit.jsonl")
    before = sorted(p.relative_to(destdir) for p in destdir.rglob("*"))
    result = _install(root, destdir)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "retired component" in result.stderr
    assert "usr/lib/systemd/system/azazel-activation-recheck.timer" in result.stderr
    assert "usr/libexec/azazel/az-knowledge-contextd" in result.stderr
    assert "state/knowledge-context" not in result.stderr
    assert "Knowledge" in result.stderr and "Nothing was changed." in result.stderr
    assert sorted(p.relative_to(destdir) for p in destdir.rglob("*")) == before
    assert not (destdir / "STAGER-RAN").exists()


# -- the remote inference transport (ADR-0014) --------------------------------


@pytest.mark.parametrize("relative", [
    *(f"{directory}/{name}" for directory in ("usr/lib/systemd/system", "etc/systemd/system",
                                              "run/systemd/system", "lib/systemd/system")
      for unit in REMOTE_INFERENCE.units for name in (unit, unit + ".d")),
    "usr/libexec/azazel/az-mio-remoted",
    "run/azazel-activation/granted/azazel-mio-remoted.service",
])
def test_each_remote_inference_file_an_older_build_left_is_found(tmp_path, relative):
    _touch(tmp_path, relative)
    assert residue(tmp_path) == (relative,)
    with pytest.raises(RuntimeError):
        require_no_remote_inference(tmp_path)
    require_no_deception(tmp_path)  # each check refuses only its own component
    require_no_knowledge_context(tmp_path)


@pytest.mark.parametrize("relative", ["var/lib/azazel/remote", "var/lib/azazel/run/remote"])
def test_each_remote_inference_directory_an_older_build_left_is_found(tmp_path, relative):
    _touch(tmp_path, relative, directory=True)
    assert residue(tmp_path) == (relative,)


def test_the_transport_account_and_group_are_found(tmp_path):
    _touch(tmp_path, "etc/passwd")
    (tmp_path / "etc/passwd").write_text(
        "root:x:0:0::/root:/bin/sh\nazremote:x:996:996::/nonexistent:/usr/sbin/nologin\n")
    _touch(tmp_path, "etc/group")
    (tmp_path / "etc/group").write_text("root:x:0:\nazremote:x:996:\nazazel-operator:x:995:\n")
    assert residue(tmp_path) == ("account:azremote", "group:azremote")


def test_a_running_remote_transport_is_found_by_its_cgroup(tmp_path):
    (tmp_path / "sys/fs/cgroup/system.slice/azazel-mio-remoted.service").mkdir(parents=True)
    assert residue(tmp_path) == ("running:azazel-mio-remoted.service",)


def test_the_remote_opt_in_records_are_kept_and_never_residue(tmp_path):
    """The opt-in store and the route ledger's rows are audit evidence."""
    for leaf in ("opt-in.json", "send.gate", "send.seal"):
        _touch(tmp_path, f"var/lib/azazel/state/mio/remote-consent/{leaf}")
    _touch(tmp_path, "var/lib/azazel/state/mio/route/2026-12-01.jsonl")
    before = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    assert residue(tmp_path) == ()
    require_none(tmp_path)
    assert sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*")) == before


def test_a_remote_transport_systemd_still_holds_is_found(tmp_path):
    host = tmp_path / "host"
    host.mkdir()
    found = retired_residue_live.residue(host, live=_live_tools(
        tmp_path, show=_show(**{"azazel-mio-remoted.service": ("not-found", "active")})))
    assert "active:azazel-mio-remoted.service" in found


def test_remote_inference_residue_makes_only_its_check_fail(tmp_path, monkeypatch):
    from azazel_nexus.audit import AuditLedger
    from test_runtime_activation_health import POLICY, _probes

    monkeypatch.setattr(activation_health, "_OWNER", os.getuid())
    ledger = AuditLedger(tmp_path / "activation.jsonl", private=True)
    host = tmp_path / "host"
    host.mkdir()
    probes, _ = _probes(retired_deception=lambda: require_no_deception(host),
                        retired_knowledge_context=lambda: require_no_knowledge_context(host),
                        retired_remote_inference=lambda: require_no_remote_inference(host))
    _touch(host, "usr/lib/systemd/system/azazel-mio-remoted.service")
    healthy, findings = collect_node_health(policy=POLICY, ledger=ledger, probes=probes)
    findings = dict(findings)
    assert healthy is False
    assert (findings["retired_remote_inference"], findings["retired_knowledge_context"],
            findings["retired_deception"]) == ("failed", "ok", "ok")


def test_a_pass_on_a_host_with_remote_inference_residue_grants_nothing(tmp_path, monkeypatch):
    from azazel_nexus_runtime import activated, activation_markers
    from test_runtime_activation_health import _probes
    from test_runtime_activation_pass import SCOPE, World, _assert_refused, _owned_by_the_test

    monkeypatch.setattr(activation_markers, "_OWNER", os.getuid())
    monkeypatch.setattr(activated, "_collect_input_status", lambda _root: {})
    monkeypatch.setattr(activation_health, "_OWNER", os.getuid())
    _owned_by_the_test(monkeypatch)
    host = tmp_path / "host"
    host.mkdir()

    def health(policy, ledger):
        probes, _ = _probes(retired_remote_inference=lambda: require_no_remote_inference(host))
        return collect_node_health(policy=policy, ledger=ledger, probes=probes)

    world = World(tmp_path / "node")
    assert sorted(world.run(health=health).granted) == list(SCOPE)
    _touch(host, "usr/libexec/azazel/az-mio-remoted")
    world2 = World(tmp_path / "node2")
    _assert_refused(world2, world2.run(health=health), ["node_health"])
    assert all(world2.manager.state(d.name) is UnitState.MASKED for d in CORE_UNITS)
    assert world2.markers() is None


def test_install_refuses_remote_inference_residue_and_keeps_the_opt_in_records(tmp_path):
    root = _copied_installer(tmp_path)
    destdir = tmp_path / "image"
    _touch(destdir, "usr/lib/systemd/system/azazel-mio-remoted.service")
    _touch(destdir, "var/lib/azazel/remote/providers.signed")
    _touch(destdir, "var/lib/azazel/state/mio/remote-consent/opt-in.json")
    before = sorted(p.relative_to(destdir) for p in destdir.rglob("*"))
    result = _install(root, destdir)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "retired component" in result.stderr
    assert "usr/lib/systemd/system/azazel-mio-remoted.service" in result.stderr
    assert "var/lib/azazel/remote" in result.stderr
    assert "remote-consent" not in result.stderr
    assert "remote inference" in result.stderr and "Nothing was changed." in result.stderr
    assert sorted(p.relative_to(destdir) for p in destdir.rglob("*")) == before
    assert not (destdir / "STAGER-RAN").exists()


# -- the local model path (ADR-0016) -----------------------------------------


@pytest.mark.parametrize("relative", [
    *(f"{directory}/{name}" for directory in ("usr/lib/systemd/system", "etc/systemd/system",
                                              "run/systemd/system", "lib/systemd/system")
      for unit in MODEL_PATH.units for name in (unit, unit + ".d")),
    "usr/libexec/azazel/az-model-fetchd",
    "usr/libexec/azazel/az-mio-locald",
    "usr/libexec/azazel/az-mio-identity",
    "usr/libexec/azazel/llama-server",
    "run/azazel-activation/granted/azazel-model-fetchd.service",
    "run/azazel-activation/granted/azazel-mio-locald.service",
])
def test_each_model_path_file_an_older_build_left_is_found(tmp_path, relative):
    _touch(tmp_path, relative)
    assert residue(tmp_path) == (relative,)
    with pytest.raises(RuntimeError):
        require_no_model_path(tmp_path)
    require_no_deception(tmp_path)  # each check refuses only its own component
    require_no_knowledge_context(tmp_path)
    require_no_remote_inference(tmp_path)


@pytest.mark.parametrize("relative", [
    "var/lib/azazel/fetch/commission", "var/lib/azazel/fetch/ready", "var/lib/azazel/models",
    "etc/azazel/model-admission", "var/lib/azazel/run/fetch", "var/lib/azazel/run/mio",
])
def test_each_model_path_directory_an_older_build_left_is_found(tmp_path, relative):
    _touch(tmp_path, relative, directory=True)
    assert residue(tmp_path) == (relative,)


def test_the_fetcher_and_locald_accounts_and_groups_are_found(tmp_path):
    _touch(tmp_path, "etc/passwd")
    (tmp_path / "etc/passwd").write_text(
        "root:x:0:0::/root:/bin/sh\nazfetch:x:994:994::/nonexistent:/usr/sbin/nologin\n"
        "azmio:x:993:993::/nonexistent:/usr/sbin/nologin\n")
    _touch(tmp_path, "etc/group")
    (tmp_path / "etc/group").write_text(
        "root:x:0:\nazfetch:x:994:\nazmio:x:993:\nazmio-advise:x:992:\n")
    assert residue(tmp_path) == ("account:azfetch", "account:azmio",
                                 "group:azfetch", "group:azmio")


@pytest.mark.parametrize("unit", ["azazel-model-fetchd.service", "azazel-mio-locald.service"])
def test_a_running_model_path_service_is_found_by_its_cgroup(tmp_path, unit):
    (tmp_path / f"sys/fs/cgroup/system.slice/{unit}").mkdir(parents=True)
    assert residue(tmp_path) == (f"running:{unit}",)


def test_the_model_path_records_are_kept_and_never_residue(tmp_path):
    """The fetcher's refusal records, locald's ledger and the explainer's
    generation results are audit evidence."""
    _touch(tmp_path, "var/lib/azazel/fetch/partial/refusals.jsonl")
    _touch(tmp_path, "var/lib/azazel/mio/local.jsonl")
    _touch(tmp_path, "var/lib/azazel/state/explain/mio-generation-results/2026-12-02.jsonl")
    before = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    assert residue(tmp_path) == ()
    require_none(tmp_path)
    assert sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*")) == before


def test_a_model_path_unit_systemd_still_holds_is_found(tmp_path):
    host = tmp_path / "host"
    host.mkdir()
    found = retired_residue_live.residue(host, live=_live_tools(
        tmp_path, show=_show(**{"azazel-model-fetchd.service": ("not-found", "active")})))
    assert "active:azazel-model-fetchd.service" in found


def test_model_path_residue_makes_only_its_check_fail(tmp_path, monkeypatch):
    from azazel_nexus.audit import AuditLedger
    from test_runtime_activation_health import POLICY, _probes

    monkeypatch.setattr(activation_health, "_OWNER", os.getuid())
    ledger = AuditLedger(tmp_path / "activation.jsonl", private=True)
    host = tmp_path / "host"
    host.mkdir()
    probes, _ = _probes(retired_deception=lambda: require_no_deception(host),
                        retired_knowledge_context=lambda: require_no_knowledge_context(host),
                        retired_remote_inference=lambda: require_no_remote_inference(host),
                        retired_model_path=lambda: require_no_model_path(host))
    _touch(host, "usr/lib/systemd/system/azazel-mio-locald.service")
    healthy, findings = collect_node_health(policy=POLICY, ledger=ledger, probes=probes)
    findings = dict(findings)
    assert healthy is False
    assert (findings["retired_model_path"], findings["retired_remote_inference"],
            findings["retired_knowledge_context"], findings["retired_deception"]) == (
        "failed", "ok", "ok", "ok")


def test_install_refuses_model_path_residue_and_keeps_its_records(tmp_path):
    root = _copied_installer(tmp_path)
    destdir = tmp_path / "image"
    _touch(destdir, "usr/lib/systemd/system/azazel-model-fetchd.service")
    _touch(destdir, "var/lib/azazel/models/trust/trust.json")
    _touch(destdir, "var/lib/azazel/fetch/partial/refusals.jsonl")
    _touch(destdir, "var/lib/azazel/mio/local.jsonl")
    before = sorted(p.relative_to(destdir) for p in destdir.rglob("*"))
    result = _install(root, destdir)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "retired component" in result.stderr
    assert "usr/lib/systemd/system/azazel-model-fetchd.service" in result.stderr
    assert "var/lib/azazel/models" in result.stderr
    assert "fetch/partial" not in result.stderr and "var/lib/azazel/mio\n" not in result.stderr
    assert "local model path" in result.stderr and "Nothing was changed." in result.stderr
    assert sorted(p.relative_to(destdir) for p in destdir.rglob("*")) == before
    assert not (destdir / "STAGER-RAN").exists()
