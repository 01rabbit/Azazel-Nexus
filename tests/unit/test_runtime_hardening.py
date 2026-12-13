"""The hardening is checked as values, not as the presence of words (#42).

Issue #36's seventh boundary says not to finish at "the setting appears in the
file". So every check here reads what the setting is *set to*, and compares it
against a declaration that something else also uses -- the layout, the unit
definitions, the address families the code is statically proven not to reach.

What this establishes: **the distribution does not contradict itself.** The
units say what the table says, the installer creates what the layout declares,
and each daemon's account is the one its unit runs as.

What it does not establish: anything about what the operating system enforces.
`HG-01` and `HG-02` stay open, and no test in this file starts a service.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from azazel_nexus.activation import ACTIVATION_CONTROLLER_UNIT, CORE_UNITS
from azazel_nexus.layout import LAYOUT
from azazel_nexus_runtime.hardening import (
    ALL_PROFILES,
    EDGE_PROBE_PREFLIGHT_UNIT,
    PROFILES,
    SHARED_HARDENING,
    UNGOVERNED_PROFILES,
    SYSTEM_ACCOUNTS,
    ServiceProfile,
    render_unit,
)
from azazel_nexus_runtime.launch_environment import BOOTSTRAP_UNSET_ENVIRONMENT

REPO_ROOT = Path(__file__).resolve().parents[2]
UNIT_DIR = REPO_ROOT / "packaging" / "systemd"
INSTALLER = (REPO_ROOT / "packaging" / "install.sh").read_text(encoding="utf-8")


def _unit(name: str) -> str:
    return (UNIT_DIR / name).read_text(encoding="utf-8")


def _settings(name: str) -> dict[str, list[str]]:
    """Every `Key=Value` in a unit file, comments excluded."""

    found: dict[str, list[str]] = {}
    for line in _unit(name).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        key, _, value = line.partition("=")
        found.setdefault(key, []).append(value)
    return found


# -- the files are what the declaration renders --------------------------


def test_every_committed_unit_is_exactly_what_the_table_renders():
    """A hand edit is a difference, and a difference is a failure.

    Generating without comparing would drift silently, which is worse than
    editing by hand -- so the comparison is the point rather than the
    generation.
    """

    for profile in ALL_PROFILES:
        assert _unit(profile.unit) == render_unit(profile), (
            f"{profile.unit} differs from what the hardening table renders. "
            "Run tools/render_units.py"
        )


def test_the_table_covers_every_unit_the_packaging_installs():
    packaged = {path.name for path in UNIT_DIR.glob("*.service")}
    declared = {profile.unit for profile in ALL_PROFILES}
    assert packaged == declared


def test_the_table_covers_every_unit_the_controller_governs():
    governed = {definition.name for definition in CORE_UNITS}
    declared = {profile.unit for profile in PROFILES}
    assert governed | {ACTIVATION_CONTROLLER_UNIT} == declared


# -- accounts -------------------------------------------------------------


#: The one pair of units that share an account (ADR 0008): the same ledger
#: daemon in its two lifetimes, the bootstrap helper and the integrated
#: loop's writer. They run one program on one chain and never together
#: (az-auditd's one-writer lock), so neither reaches anything the other
#: does not already hold.
AUDIT_PAIR = ("azazel-auditd-loop.service", "azazel-auditd.service")


def test_each_daemon_has_its_own_account():
    # root is the controller's; every other daemon has an account of its own,
    # except the audit pair.
    accounts = [profile.account for profile in PROFILES
                if profile.account != "root" and profile.unit != AUDIT_PAIR[0]]
    assert len(set(accounts)) == len(accounts), (
        "two daemons share an account, so a fault in one runs with the "
        "other's access"
    )
    shared = sorted(p.unit for p in PROFILES if p.account == "azaudit")
    assert tuple(shared) == AUDIT_PAIR


def test_the_audit_pair_differs_only_in_lifetime():
    """Same program, account, groups, families and writable leaves (ADR 0008)."""
    loop, helper = (next(p for p in PROFILES if p.unit == unit) for unit in AUDIT_PAIR)
    from azazel_nexus_runtime import hardening

    for field in ("account", "address_families", "read_write_paths",
                  "optional_read_write_paths", "supplementary_groups", "unit_type"):
        assert getattr(loop, field) == getattr(helper, field), field
    # The helper is bound to the controller and starts without a marker (the
    # bootstrap starts it); the loop writer is granted like a loop unit and
    # outlives the controller's exit.
    assert helper.binds_to == (ACTIVATION_CONTROLLER_UNIT,) and loop.binds_to == ()
    assert loop.requires == loop.after == (ACTIVATION_CONTROLLER_UNIT,)
    assert loop.conditions == hardening._grant_condition(loop.unit)
    assert loop.executable == "/usr/libexec/azazel/az-auditd-loop"
    import tomllib
    scripts = tomllib.loads((REPO_ROOT / "runtime/pyproject.toml").read_text())["project"]["scripts"]
    assert scripts["az-auditd-loop"] == scripts["az-auditd"] == "azazel_nexus_runtime.auditd:main"


def test_only_the_activation_controller_is_root():
    """The reason the other three are not.

    Unmasking a unit means writing under /etc/systemd/system. Isolating that
    in one daemon is what leaves the rest unprivileged; spreading it makes
    least privilege a comment.
    """

    roots = [p.unit for p in PROFILES if p.account == "root"]
    assert roots == [ACTIVATION_CONTROLLER_UNIT]


def test_the_unit_account_is_the_one_the_library_declares():
    by_unit = {profile.unit: profile.account for profile in PROFILES}
    for definition in CORE_UNITS:
        assert by_unit[definition.name] == definition.account


def test_the_installer_creates_every_non_root_account():
    """The accounts it loops over are exactly the declared ones, and it
    actually calls `useradd`.

    The first version grepped for each name anywhere in the script, which the
    loop header satisfies -- so deleting the `useradd` call left it green. A
    mention is not a creation.
    """

    loop = re.search(r"for account in ([^;]+); do", INSTALLER)
    assert loop, "the installer has no account-creation loop"
    assert sorted(loop.group(1).split()) == sorted(SYSTEM_ACCOUNTS)
    assert re.search(r'\buseradd\b[^\n]*"\$account"', INSTALLER), (
        "the loop names the accounts and never creates one"
    )
    assert "root" not in SYSTEM_ACCOUNTS, "root is not an account to create"


def test_every_created_account_is_non_login():
    assert "--shell /usr/sbin/nologin" in INSTALLER
    assert "--no-create-home" in INSTALLER
    assert "--system" in INSTALLER


def test_every_group_the_layout_names_is_created_or_is_a_daemon_account():
    created = set(SYSTEM_ACCOUNTS)
    for spec in LAYOUT:
        if spec.group == "root":
            continue
        assert spec.group in created or re.search(
            rf"groupadd --system {re.escape(spec.group)}\b", INSTALLER
        ), f"{spec.path} is grouped to {spec.group}, which nothing creates"


# -- address families -----------------------------------------------------


def test_a_directory_grouped_to_an_account_must_grant_that_group_something():
    """Otherwise the group is documentation.

    `/etc/azazel/commissioning` is grouped to `azcommission` so that daemon
    can write the record. A spec that named the group and left the group bits
    clear would look like least privilege and be no privilege.
    """

    from azazel_nexus.layout import PathSpec

    with pytest.raises(ValueError):
        PathSpec("/var/lib/azazel/run", 0o700, "sockets", group="azazel-operator")
    # And the declared ones all pass it.
    for spec in LAYOUT:
        if spec.group != "root":
            assert spec.mode & 0o070


def test_no_unit_is_allowed_an_internet_family():
    """No exemption at all, and `AF_PACKET` for nobody.

    The history of this assertion is the history of the boundary:

    | when | what it said |
    | --- | --- |
    | before Nexus#105 | no unit at all may take an internet family |
    | Nexus#105 | one may: the artifact fetcher, by a field it must set |
    | Nexus#98 | two may, and the second is a **different field** |
    | ADR-0014 | one again: the remote inference transport and its field were removed |
    | ADR-0016 | none again: the artifact fetcher and its field were removed |
    | ADR-0029 | still none; one governed unit, the WAN Suricata, takes `AF_PACKET` |
    | ADR-0030 | one, pinned by unit name: M.I.O. advice, `AF_INET` to `127.0.0.1` only |

    The two exemptions were the remote inference transport
    (`is_inference_transport`, removed on 2026-12-02 with ADR-0014) and the
    artifact fetcher (`is_artifact_fetcher`, removed with its unit, the
    local model host and their accounts by ADR-0016).

    Naming each loosening and each tightening here is the point: a hardening
    guarantee that quietly changed and left no trace is one nobody can audit.
    """

    for profile in PROFILES:
        settings = _settings(profile.unit)
        families = settings["RestrictAddressFamilies"]
        assert len(families) == 1
        allowed = set(families[0].split())
        if profile.unit == "azazel-mio-advised.service":
            assert allowed == {"AF_UNIX", "AF_INET"}
            assert settings["IPAddressDeny"] == ["any"]
            assert settings["IPAddressAllow"] == ["localhost"]
            continue
        if profile.unit == "azazel-wan-suricata.service":
            # ADR-0029 D4: the WAN Suricata reads packets (AF_PACKET), pinned
            # in `_check_decoy_unit`. Still no internet family.
            assert allowed == {"AF_UNIX", "AF_NETLINK", "AF_PACKET"}
        else:
            assert "AF_PACKET" not in allowed
        assert allowed & {"AF_INET", "AF_INET6"} == set(), profile.unit
        assert "IPAddressAllow" not in settings, profile.unit


@pytest.mark.parametrize("change", [
    {"address_families": ("AF_UNIX", "AF_INET", "AF_INET6")},
    {"address_families": ("AF_UNIX", "AF_INET", "AF_PACKET")},
    {"capability_bounding_set": ("CAP_NET_RAW",)},
    {"supplementary_groups": ("azincident-recent", "azknowledge-read", "azaudit-submit")},
    # ADR-0030 Q3 (owner, 2026-12-12): never the operator group.
    {"supplementary_groups": ("azazel-operator", "azknowledge-read")},
    {"supplementary_groups": ("azincident-recent", "azknowledge-read", "azazel-operator")},
    {"extra": (("PrivateNetwork", "yes"),)},
    {"read_write_paths": ("/var/lib/azazel/state/mio-advice", "/var/lib/azazel/edge-core")},
    {"account": "azmioentry"},
    {"conditions": ()},
])
def test_the_mio_advice_unit_is_pinned_whole(change):
    """ADR-0030 D6: the one internet family is not a door any other field widens."""
    from dataclasses import replace

    profile = next(p for p in PROFILES if p.unit == "azazel-mio-advised.service")
    with pytest.raises(ValueError):
        replace(profile, **change)


def test_only_the_advice_unit_carries_the_recent_copy_group():
    """ADR-0030 Q3: the explainer's copy for advice is read by one unit."""

    carriers = [p.unit for p in PROFILES
                if "azincident-recent" in p.supplementary_groups]
    assert carriers == ["azazel-mio-advised.service"]
    advice = next(p for p in PROFILES if p.unit == "azazel-mio-advised.service")
    assert "azazel-operator" not in advice.supplementary_groups
    explainer = next(p for p in PROFILES if p.unit == "azazel-incident-explaind.service")
    assert "/var/lib/azazel/run/incident-recent-advice" in explainer.optional_read_write_paths


def test_no_other_unit_may_borrow_the_advice_units_family():
    from dataclasses import replace

    other = next(p for p in PROFILES if p.unit == "azazel-mio-referenced.service")
    with pytest.raises(ValueError):
        replace(other, address_families=("AF_UNIX", "AF_INET"))
    advice = next(p for p in PROFILES if p.unit == "azazel-mio-advised.service")
    with pytest.raises(ValueError):
        replace(advice, unit="azazel-mio-other.service")


def test_no_profile_holds_a_network_role():
    """The network roles were removed with their units (ADR-0014, ADR-0016);
    no profile can declare one any more."""

    for role in ("is_inference_transport", "is_artifact_fetcher", "is_model_host"):
        assert not any(hasattr(p, role) for p in PROFILES), role
    retired_units = {"azazel-mio-remoted.service", "azazel-model-fetchd.service",
                     "azazel-mio-locald.service"}
    assert not any(p.unit in retired_units or p.account in {"azremote", "azfetch", "azmio"}
                   for p in PROFILES)


def test_a_profile_with_an_internet_family_cannot_be_built():
    with pytest.raises(ValueError):
        ServiceProfile(
            unit="azazel-sneaky.service",
            executable="/usr/libexec/azazel/az-sneaky",
            account="azsneaky",
            description="d",
            documentation="u",
            address_families=("AF_UNIX", "AF_INET"),
            read_write_paths=(),
        )
    # And the old exemption field is not accepted at all.
    with pytest.raises(TypeError):
        ServiceProfile(
            unit="azazel-fetcher.service",
            executable="/usr/libexec/azazel/az-fetcher",
            account="azsneaky",
            description="d",
            documentation="u",
            address_families=("AF_UNIX", "AF_INET"),
            read_write_paths=(),
            is_artifact_fetcher=True,
        )


def test_only_commissioning_and_activation_readers_are_allowed_netlink():
    """Both collect IFLA_PERM_ADDRESS; neither can administer networking.

    Activation's full-evidence loader requires current hardware, not a cached
    commissioning result. Keep this explicit expansion bounded to two units.
    """

    # ADR-0029 D4: the decoy's table and delay (nft and tc speak netlink,
    # CAP_NET_ADMIN) and the WAN Suricata are pinned in `_check_decoy_unit`
    # and tested in test_decoy.py.
    decoy_netlink = ("azazel-decoy-shape.service", "azazel-wan-suricata.service")
    with_netlink = [
        profile.unit
        for profile in PROFILES
        if "AF_NETLINK" in _settings(profile.unit)["RestrictAddressFamilies"][0]
        and profile.unit not in decoy_netlink
    ]
    assert with_netlink == ["azazel-activated.service", "azazel-commissiond.service"]
    for unit in with_netlink:
        settings = _settings(unit)
        assert settings["RestrictAddressFamilies"] == ["AF_UNIX AF_NETLINK"]
        assert settings["CapabilityBoundingSet"] == {
            "azazel-activated.service": ["CAP_DAC_READ_SEARCH"],
        }.get(unit, [""])
        assert settings["AmbientCapabilities"] == [""]
        assert settings["IPAddressDeny"] == ["any"]


def test_a_profile_asking_for_an_internet_family_cannot_be_built():
    with pytest.raises(ValueError):
        ServiceProfile(
            unit="azazel-bad.service",
            executable="/usr/libexec/azazel/az-bad",
            account="azbad",
            description="d",
            documentation="u",
            address_families=("AF_UNIX", "AF_INET"),
            read_write_paths=(),
        )


def test_every_unit_denies_ip_addresses():
    for profile in PROFILES:
        assert _settings(profile.unit)["IPAddressDeny"] == ["any"]


# -- capabilities ---------------------------------------------------------


def test_every_unit_but_the_controller_has_an_empty_capability_bounding_set():
    """Not "a small set". Empty.

    A bounding set is what a daemon may ever acquire, and none of these needs
    anything: the one that talks to the kernel does it over a route netlink
    socket, which is a read.
    """

    for profile in PROFILES:
        if profile.unit == "azazel-activated.service":
            continue
        settings = _settings(profile.unit)
        if profile.unit in ("azazel-decoy-shape.service", "azazel-wan-suricata.service"):
            # ADR-0029 D4, pinned in `_check_decoy_unit`: not root, so the
            # ambient set equals the bounding set.
            expected = {"azazel-decoy-shape.service": ["CAP_NET_ADMIN"],
                        "azazel-wan-suricata.service": ["CAP_NET_RAW CAP_NET_ADMIN"]}
            assert settings["CapabilityBoundingSet"] == expected[profile.unit]
            assert settings["AmbientCapabilities"] == expected[profile.unit]
            continue
        assert settings["CapabilityBoundingSet"] == [""]
        assert settings["AmbientCapabilities"] == [""]
        if profile.unit == "azazel-commissiond.service":
            assert settings["SupplementaryGroups"] == ["azknowledge azaudit-submit"]
        elif profile.unit == "azazel-edge-gateway.service":
            assert settings["SupplementaryGroups"] == ["azedge"]
        elif profile.unit == "azazel-knowledge-lited.service":
            # auditd's append-only listener only (P4 import records).
            assert settings["SupplementaryGroups"] == ["azaudit-submit"]
        elif profile.unit == "azazel-mio-entryd.service":
            assert settings["SupplementaryGroups"] == ["azazel-operator"]
        elif profile.unit == "azazel-mio-referenced.service":
            # Verified playbooks only: no Knowledge, model or operator group.
            assert settings["SupplementaryGroups"] == ["azmission-read"]
        elif profile.unit == "azazel-incident-explaind.service":
            assert settings["SupplementaryGroups"] == [
                "azincident-read azknowledge-read azaudit-submit azmio-advise"]
        elif profile.unit == "azazel-mio-advised.service":
            # ADR-0030 D6 and Q3: the explainer's recent copy, through a
            # read-only group of its own, and the Lite read socket.
            assert settings["SupplementaryGroups"] == ["azincident-recent azknowledge-read"]
        elif profile.unit == "azazel-edge-intaked.service":
            # ADR-0029 D6, owner Q12: the decoy's contacts file, no username in it.
            assert settings["SupplementaryGroups"] == ["azlure-intake"]
        else:
            assert "SupplementaryGroups" not in settings


def test_capabilities_and_supplementary_groups_have_an_exact_allowlist():
    """Owner-approved: root controller gets exactly CAP_DAC_READ_SEARCH and
    SupplementaryGroups=azazel-operator; commissiond gets the read-only
    trust consumer group to preserve its GID on published files. Entryd
    needs the operator group to connect to provider sockets."""

    widened = {
        profile.unit
        for profile in PROFILES
        if profile.capability_bounding_set or profile.supplementary_groups
    }
    assert widened == {
        "azazel-edge-gateway.service",
        # ADR-0029 D4: the decoy's table and delay, and the WAN Suricata.
        "azazel-decoy-shape.service", "azazel-wan-suricata.service",
        "azazel-activated.service", "azazel-commissiond.service",
        "azazel-mio-entryd.service",
        "azazel-mio-referenced.service",
        "azazel-incident-explaind.service", "azazel-knowledge-lited.service",
        "azazel-mio-advised.service",
        # ADR-0029 D6, owner Q12: the decoy's contacts file, read-only group.
        "azazel-edge-intaked.service",
    }
    settings = _settings("azazel-activated.service")
    assert settings["User"] == ["root"]
    assert settings["CapabilityBoundingSet"] == ["CAP_DAC_READ_SEARCH"]
    assert settings["AmbientCapabilities"] == [""]
    assert settings["SupplementaryGroups"] == ["azazel-operator"]
    assert settings["NoNewPrivileges"] == ["yes"]


@pytest.mark.parametrize("bounding,groups", [
    (("CAP_DAC_READ_SEARCH", "CAP_DAC_OVERRIDE"), ("azazel-operator",)),
    (("CAP_DAC_OVERRIDE",), ("azazel-operator",)),
    (("CAP_DAC_READ_SEARCH",), ("azazel-operator", "wheel")),
    (("CAP_DAC_READ_SEARCH",), ()),
    ((), ("azazel-operator",)),
])
def test_a_wider_or_different_controller_declaration_does_not_render_the_unit(
    bounding, groups,
):
    from dataclasses import replace

    controller = next(p for p in PROFILES if p.unit == "azazel-activated.service")
    changed = replace(
        controller, capability_bounding_set=bounding, supplementary_groups=groups,
    )
    assert render_unit(changed) != _unit("azazel-activated.service")


def test_every_unit_refuses_new_privileges():
    for profile in PROFILES:
        assert _settings(profile.unit)["NoNewPrivileges"] == ["yes"]


# -- writable paths and the runtime directory -----------------------------


def test_every_writable_path_is_one_the_layout_declares():
    """A writable path nobody declared is one nobody set the owner of."""

    declared = {spec.path for spec in LAYOUT} | {
        "/etc/systemd/system", "/run/systemd/system.control",
        "/run/azazel-nexus-bootstrap", "/run/azazel-activation",
    }
    for profile in PROFILES:
        for path in _settings(profile.unit).get("ReadWritePaths", []):
            # "-" marks an optional path; it is still one the layout declares.
            assert path.removeprefix("-") in declared, f"{profile.unit} writes to undeclared {path}"


def test_only_the_activation_controller_may_write_unit_files():
    writers = [
        profile.unit
        for profile in PROFILES
        if "/etc/systemd/system" in _settings(profile.unit).get("ReadWritePaths", [])
    ]
    assert writers == [ACTIVATION_CONTROLLER_UNIT]


def test_overlay_write_scope_and_boot_provisioning_order_are_controller_only():
    writers = [profile.unit for profile in PROFILES
               if "/run/systemd/system.control" in profile.read_write_paths]
    assert writers == [ACTIVATION_CONTROLLER_UNIT]
    controller = next(profile for profile in PROFILES if profile.unit == ACTIVATION_CONTROLLER_UNIT)
    assert "systemd-tmpfiles-setup.service" in controller.after
    assert not {"/run", "/run/systemd"} & set(controller.read_write_paths)
    claim_writers = [profile.unit for profile in PROFILES
                     if "/run/azazel-nexus-bootstrap" in profile.read_write_paths]
    assert claim_writers == [ACTIVATION_CONTROLLER_UNIT]
    assert controller.conditions == (
        ("ConditionPathExists", "!/run/azazel-nexus-bootstrap/controller-used"),
    )
    # Besides the controller's once-claim, only the per-boot grant markers
    # (#206 §5), and only on the governed loop units.
    assert all(
        profile.conditions == (
            ("ConditionPathExists", f"/run/azazel-activation/granted/{profile.unit}"),
        ) if profile.unit in GRANT_LOOP_UNITS else
        not any(key == "ConditionPathExists" for key, _ in profile.conditions)
        for profile in PROFILES
        if profile.unit != ACTIVATION_CONTROLLER_UNIT
    )
    from dataclasses import replace
    with pytest.raises(ValueError, match="only by the activation controller"):
        replace(controller, unit="azazel-other.service")


#: Every governed unit except the bootstrap pair: the loop units (§2 of
#: docs/activation-observe-baseline.md, with the loop's audit writer since
#: ADR 0008) and the watchdog. (The fetcher and the local and remote model
#: hosts left with ADR-0014 and ADR-0016.)
GRANT_LOOP_UNITS = frozenset({
    "azazel-auditd-loop.service",
    # ADR-0029: the Edge-directed decoy's four governed parts.
    "azazel-decoy-shape.service",
    "azazel-decoy.service",
    "azazel-wan-suricata.service",
    "azazel-decoy-evidence.service",
    "azazel-edge-core.service",
    "azazel-edge-gateway.service",
    "azazel-edge-intaked.service",
    "azazel-edge-probed.service",
    "azazel-incident-explaind.service",
    "azazel-knowledge-lited.service",
    "azazel-mio-entryd.service",
    "azazel-mio-referenced.service",
    "azazel-mio-advised.service",
    "azazel-watchdog.service",
})


def test_condition_path_exists_is_present_exactly_on_the_marker_units():
    """Each governed unit but the bootstrap pair starts only with this boot's marker.

    The controller's READY releases queued starts of every unit that
    Requires= it; with the condition, none of them starts without a marker
    this boot's pass wrote. auditd and commissiond are started by the
    supporting-only bootstrap, which writes no marker, so they must not carry
    the condition (residual: masked on the ordinary path and BindsTo= the
    controller).
    """
    from azazel_nexus.activation import CORE_UNITS
    from azazel_nexus_runtime.activation_markers import (
        GRANTABLE_UNITS,
        MARKER_GUARDED_UNITS,
    )
    from azazel_nexus_runtime.hardening import GRANT_MARKER_UNITS

    assert GRANT_LOOP_UNITS == {d.name for d in CORE_UNITS} - {
        "azazel-auditd.service", "azazel-commissiond.service"}
    assert GRANTABLE_UNITS < GRANT_LOOP_UNITS
    assert MARKER_GUARDED_UNITS <= set(GRANT_MARKER_UNITS)
    for profile in ALL_PROFILES:
        if ACTIVATION_CONTROLLER_UNIT in profile.requires and profile.unit not in (
                "azazel-auditd.service", "azazel-commissiond.service",
                "azazel-observation-watch.service", "azazel-gateway-observation-watch.service",
                "azazel-edge-gateway-source.service"):
            assert profile.unit in GRANT_LOOP_UNITS, profile.unit
    from azazel_nexus_runtime.activation_markers import GRANT_MARKER_DIRECTORY
    from azazel_nexus_runtime.hardening import GRANT_MARKER_UNITS

    assert set(GRANT_MARKER_UNITS) == GRANT_LOOP_UNITS
    for profile in ALL_PROFILES:
        markers = [value for value in _settings(profile.unit).get("ConditionPathExists", [])
                   if "azazel-activation" in value]
        if profile.unit in GRANT_LOOP_UNITS:
            assert markers == [f"{GRANT_MARKER_DIRECTORY}/{profile.unit}"], profile.unit
        elif profile.unit in ("azazel-edge-gateway-source.service", "azazel-gateway-observation-watch.service"):
            assert markers == [f"{GRANT_MARKER_DIRECTORY}/azazel-edge-gateway.service"]
        elif profile.unit == "azazel-observation-watch.service":
            assert markers == [f"{GRANT_MARKER_DIRECTORY}/azazel-edge-core.service"]
            assert _settings(profile.unit)["TimeoutStartSec"] == ["30s"]
            assert _settings(profile.unit)["WatchdogSec"] == ["3s"]
        else:
            assert markers == [], profile.unit
    for unit in ("azazel-auditd.service", "azazel-commissiond.service"):
        assert "ConditionPathExists" not in _settings(unit)


def test_only_the_controller_may_write_grant_markers_and_it_stays_optional():
    writers = [profile.unit for profile in ALL_PROFILES
               if any(path.removeprefix("-") == "/run/azazel-activation"
                      for path in _settings(profile.unit).get("ReadWritePaths", []))]
    assert writers == [ACTIVATION_CONTROLLER_UNIT]
    # Optional so a node without the tmpfiles directory still narrows; then no
    # marker can be written and nothing granted can start.
    assert "-/run/azazel-activation" in _settings(ACTIVATION_CONTROLLER_UNIT)["ReadWritePaths"]
    # A separate root-owned directory, never under any unit's RuntimeDirectory:
    # systemd chowns a runtime directory to the unit's account and removes it
    # when that unit stops, which would hand over or delete the markers.
    from pathlib import PurePosixPath
    from azazel_nexus_runtime.activation_markers import GRANT_MARKER_DIRECTORY
    marker = PurePosixPath(GRANT_MARKER_DIRECTORY)
    for profile in ALL_PROFILES:
        declared = [value for value in _settings(profile.unit).get("RuntimeDirectory", [])]
        for name in declared + ([profile.runtime_directory] if profile.runtime_directory else []):
            for item in name.split():
                runtime = PurePosixPath("/run") / item
                assert runtime != marker and runtime not in marker.parents, (profile.unit, item)
    from dataclasses import replace
    entry = next(profile for profile in ALL_PROFILES if profile.unit == "azazel-mio-entryd.service")
    with pytest.raises(ValueError, match="grant markers are writable only"):
        replace(entry, optional_read_write_paths=("/run/azazel-activation",))


def test_only_the_three_lifetime_units_override_default_shutdown_dependencies():
    restricted = {
        "azazel-activated.service",
        "azazel-auditd.service",
        "azazel-commissiond.service",
    }
    assert {profile.unit for profile in PROFILES if not profile.default_dependencies} == restricted
    for profile in PROFILES:
        if profile.unit in restricted:
            assert profile.default_dependencies is False
            assert profile.before == ("shutdown.target",)
            assert profile.conflicts == ("shutdown.target",)
            settings = _settings(profile.unit)
            assert settings["DefaultDependencies"] == ["no"]
            assert settings["Before"] == ["shutdown.target"]
            assert settings["Conflicts"] == ["shutdown.target"]
        else:
            assert profile.default_dependencies is True
            assert profile.before == ()
            assert profile.conflicts == ()


def test_only_bootstrap_lifetime_units_clear_launcher_environment():
    expected_units = {
        "azazel-activated.service",
        "azazel-auditd.service",
        "azazel-commissiond.service",
    }
    actual_units = {
        profile.unit for profile in PROFILES
        if {key for key, _ in profile.extra}
        & {"SetLoginEnvironment", "UnsetEnvironment"}
    }
    assert actual_units == expected_units

    expected_unset = " ".join(BOOTSTRAP_UNSET_ENVIRONMENT)
    for profile in PROFILES:
        extras = dict(profile.extra)
        if profile.unit in expected_units:
            assert extras["SetLoginEnvironment"] == "no"
            assert extras["UnsetEnvironment"] == expected_unset
            assert profile.default_dependencies is False
            assert profile.before == ("shutdown.target",)
            assert profile.conflicts == ("shutdown.target",)
        else:
            assert "SetLoginEnvironment" not in extras
            assert "UnsetEnvironment" not in extras
        assert not {"EnvironmentFile", "DefaultDependencies"} & extras.keys()
        if profile.unit not in ("azazel-edge-core.service", "azazel-edge-gateway.service"):
            assert "Environment" not in extras

    authority = {
        profile.unit: (profile.account, profile.address_families)
        for profile in PROFILES if profile.unit in expected_units
    }
    assert authority == {
        "azazel-activated.service": ("root", ("AF_UNIX", "AF_NETLINK")),
        "azazel-auditd.service": ("azaudit", ("AF_UNIX",)),
        "azazel-commissiond.service": ("azcommission", ("AF_UNIX", "AF_NETLINK")),
    }


def test_a_profile_writing_outside_the_layout_cannot_be_built():
    with pytest.raises(ValueError):
        ServiceProfile(
            unit="azazel-bad.service",
            executable="/usr/libexec/azazel/az-bad",
            account="azbad",
            description="d",
            documentation="u",
            address_families=("AF_UNIX",),
            read_write_paths=("/etc/shadow",),
        )


def test_systemd_runtime_directory_is_separate_from_persistent_socket_tree():
    """systemd's `/run/azazel` is distinct from `/var/lib/azazel/run`."""

    for profile in PROFILES:
        settings = _settings(profile.unit)
        if not profile.runtime_directory:
            assert "RuntimeDirectory" not in settings
            continue
        mode = settings["RuntimeDirectoryMode"][0]
        if profile.unit in ("azazel-decoy-shape.service", "azazel-decoy-evidence.service"):
            # ADR-0029: the WAN file and Edge's separation evidence are read
            # by other accounts (the WAN Suricata, the evidence check, Edge);
            # neither holds a secret.
            assert int(mode, 8) == 0o755
            continue
        assert int(mode, 8) == 0o750


def test_no_unit_shares_the_bare_runtime_directory_with_the_controller():
    """No unit declares `RuntimeDirectory=azazel`, and no two share a leaf (#206 P6).

    The controller is `Type=notify`, sends READY after its pass and exits
    within milliseconds. When it and the governed loop units it grants
    (ordered `After=` it) all declared the bare `azazel`, its exit removed
    `/run/azazel` exactly as those units set up their execution directories:
    the VM rehearsal saw edge-probed, mio-entryd and knowledge-lited fail with
    233/RUNTIME_DIRECTORY, and a unit that won the race would have had the
    directory removed under it all the same. The same holds for any two
    units sharing a name, since systemd removes a runtime directory when any
    unit declaring it stops. A unit that owns something under `/run` names its
    own leaf; for a nested `azazel/<leaf>` systemd creates `/run/azazel`
    root-owned and removes only the leaf.
    """

    owners: dict[str, str] = {}
    for profile in ALL_PROFILES:
        declared = [item for value in _settings(profile.unit).get("RuntimeDirectory", [])
                    for item in value.split()]
        assert declared == profile.runtime_directory.split(), profile.unit
        for name in declared:
            assert name.strip("/") != "azazel", profile.unit
            assert name not in owners, (profile.unit, owners.get(name))
            owners[name] = profile.unit
    assert not _settings(ACTIVATION_CONTROLLER_UNIT).get("RuntimeDirectory")
    # Every unit the controller grants starts after its exit; none may own a
    # runtime directory the controller's stop could remove.
    from azazel_nexus_runtime.activation_markers import GRANT_MARKER_DIRECTORY
    gated = [profile for profile in ALL_PROFILES
             if f"ConditionPathExists={GRANT_MARKER_DIRECTORY}/{profile.unit}"
             in _unit(profile.unit)]
    assert gated
    for profile in gated:
        assert "azazel" not in _settings(profile.unit).get("RuntimeDirectory", []), profile.unit


# -- the installer agrees with all of it ----------------------------------


def test_the_installer_installs_every_declared_unit():
    for profile in PROFILES:
        assert f"systemd/{profile.unit}" in INSTALLER


def test_the_installer_checks_for_every_declared_executable():
    for profile in PROFILES:
        binary = Path(profile.executable.split()[0]).name
        assert binary in INSTALLER, (
            f"{profile.unit} execs {binary} and the preflight does not check "
            "for it, so the refusal would miss exactly this unit"
        )


def test_the_shared_hardening_is_applied_to_every_unit_without_exception():
    for profile in PROFILES:
        settings = _settings(profile.unit)
        for key, value in SHARED_HARDENING:
            if (key == "CapabilityBoundingSet"
                    and profile.unit == "azazel-activated.service"):
                value = "CAP_DAC_READ_SEARCH"
            if key in ("CapabilityBoundingSet", "AmbientCapabilities") and profile.unit in (
                    "azazel-decoy-shape.service", "azazel-wan-suricata.service"):
                # ADR-0029 D4, pinned in `_check_decoy_unit`.
                value = " ".join(profile.capability_bounding_set)
            assert settings.get(key) == [value], (
                f"{profile.unit} sets {key} to {settings.get(key)} and the "
                f"shared declaration says {value!r}"
            )


def test_the_generator_is_deterministic():
    """Two runs produce the same bytes, so the comparison above is meaningful."""

    for profile in PROFILES:
        assert render_unit(profile) == render_unit(profile)


def test_the_units_say_they_are_generated():
    for profile in PROFILES:
        assert _unit(profile.unit).startswith("# Generated from")


@pytest.mark.parametrize(
    ("unit", "account", "paths", "read_only"),
    [
        (
            "azazel-mio-entryd.service", "azmioentry",
            ["/var/lib/azazel/state/mio", "/var/lib/azazel/run/mio-entry",
             "/var/lib/azazel/run/mio-advise", "-/var/lib/azazel/run/mio-status",
             "-/var/lib/azazel/run/ui-read/mio"],
            None,
        ),
        (
            "azazel-knowledge-lited.service", "azknowledge",
            ["/var/lib/azazel/knowledge", "/var/lib/azazel/run/knowledge",
             "/var/lib/azazel/run/knowledge-read",
             "/var/lib/azazel/state/knowledge", "-/var/lib/azazel/run/knowledge-status",
             "-/var/lib/azazel/run/ui-read/knowledge"],
            ["/var/lib/azazel/lite-trust"],
        ),
    ],
)
def test_entry_and_knowledge_profiles_have_exact_least_privilege_scope(
    unit, account, paths, read_only
):
    settings = _settings(unit)
    assert settings["User"] == [account]
    assert settings["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert settings["ReadWritePaths"] == paths
    assert settings.get("ReadOnlyPaths") == read_only
    assert settings["CapabilityBoundingSet"] == [""]
    assert settings["AmbientCapabilities"] == [""]
    assert settings["Requires"] == [ACTIVATION_CONTROLLER_UNIT]


@pytest.mark.parametrize(
    ("unit", "sockets", "paths"),
    [
        ("azazel-auditd.service", ("audit", "audit-submit"),
         ["/var/lib/azazel/run/audit", "/var/lib/azazel/run/audit-submit",
          "/var/lib/azazel/state/audit", "/var/lib/azazel/state/auditd",
          "-/var/lib/azazel/run/audit-status", "-/var/lib/azazel/run/ui-read/audit"]),
        ("azazel-watchdog.service", ("watchdog",),
         ["/var/lib/azazel/run/watchdog", "/var/lib/azazel/state/watchdog"]),
    ],
)
def test_socket_daemons_write_only_their_own_run_leaf(unit, sockets, paths):
    """Each of these creates only its sockets under the run tree, each in its
    installer-owned leaf, so those leaves are the whole of its run-tree grant.
    auditd has two: the operator socket and the explainer's append-only one,
    plus its capacity snapshot leaf (#211) and the read-only UI's copy of it
    (ADR-0007), which hold no socket."""

    from azazel_nexus_runtime.runtime_paths import audit_status_path, socket_path, ui_copy_path

    written = _settings(unit)["ReadWritePaths"]
    assert written == paths
    run_grants = [p for p in written if p.lstrip("-") == "/var/lib/azazel/run"
                  or p.lstrip("-").startswith("/var/lib/azazel/run/")]
    # Optional ("-"): a missing snapshot leaf must not stop auditd's start.
    snapshot = (["-/var/lib/azazel/run/" + audit_status_path().parent.name,
                 "-/var/lib/azazel/run/ui-read/" + ui_copy_path("audit_status").parent.name]
                if unit == "azazel-auditd.service" else [])
    assert run_grants == ["/var/lib/azazel/run/" + socket_path(name).parent.name
                          for name in sockets] + snapshot


def test_no_unprivileged_unit_holds_the_run_root():
    """Every unprivileged unit writes only its own run leaf. The root
    controller's grant is `/var/lib/azazel` as a whole and is not this test's
    subject."""

    holders = {
        profile.unit for profile in PROFILES
        if "/var/lib/azazel/run" in profile.read_write_paths
    }
    assert holders == set()


def test_the_edge_probe_writes_only_its_result_leaf():
    """The Edge probe writes its result by temp file and rename, which needs
    the directory writable -- so the directory is a leaf of its own, owned by
    the probe's account and group-readable by operators (who run `status`)."""

    from azazel_nexus.edge_package import PROBE_STATE_PATH
    from azazel_nexus.layout import spec_for

    leaf = "/var/lib/azazel/run/edge-probe"
    assert str(PROBE_STATE_PATH.parent) == leaf
    assert _settings("azazel-edge-probed.service")["ReadWritePaths"] == [leaf]
    spec = spec_for(leaf)
    assert (spec.owner, spec.group, spec.mode) == ("azprobe", "azazel-operator", 0o2750)
    assert spec.mode & 0o007 == 0
    run = spec_for("/var/lib/azazel/run")
    assert (run.owner, run.mode) == ("root", 0o711)


def test_entry_can_traverse_and_connect_to_provider_socket_leaves():
    # Provider leaves are operator-group 2710 and their sockets are 0660.
    assert _settings("azazel-mio-entryd.service")["SupplementaryGroups"] == [
        "azazel-operator",
    ]


def test_entry_gets_private_commissioning_snapshot_without_a_protection_key():
    settings = _settings("azazel-mio-entryd.service")
    assert settings["User"] == ["azmioentry"]
    assert settings["LoadCredential"] == [
        "mio-profile_commissioning-proposal.expected.json:"
        "/etc/azazel/commissioning/commissioning-proposal.expected.json",
        "mio-profile_commissioning-proposal.json:"
        "/etc/azazel/commissioning/commissioning-proposal.json",
        "mio-profile_commissioning-proposal.sig:/etc/azazel/mio-profile/commissioning-proposal.sig",
        "mio-trust:/etc/azazel/operator-trust/operators.json",
        "mio-node:/etc/azazel/node.yaml",
    ]
    # Every source has a non-empty fallback, so a locked commissioning volume
    # (missing source files) starts the unit with CORE instead of failing it.
    assert settings["SetCredential"] == [
        source.split(":", 1)[0] + ":absent" for source in settings["LoadCredential"]
    ]
    sources = [source.split(":", 1)[1] for source in settings["LoadCredential"]]
    # Never a directory source on the commissioning volume (drafts, records):
    # only the two fixed proposal files, read in place and never copied (#244).
    assert [s for s in sources if s.startswith("/etc/azazel/commissioning")] == [
        "/etc/azazel/commissioning/commissioning-proposal.expected.json",
        "/etc/azazel/commissioning/commissioning-proposal.json",
    ]
    # The unencrypted profile directory supplies only the reviewed signature.
    assert [s for s in sources if s.startswith("/etc/azazel/mio-profile")] == [
        "/etc/azazel/mio-profile/commissioning-proposal.sig",
    ]
    assert not any("secrets" in s or s.endswith(".key") for s in sources)
    assert settings["CapabilityBoundingSet"] == [""]


def test_no_packaged_unit_has_an_empty_set_credential():
    """systemd drops `SetCredential=ID:` with an empty value as invalid syntax.

    The fallback then silently does not exist, and a missing LoadCredential
    source fails the unit start (243/CREDENTIALS) instead of using it. Found on
    the Debian 13 test VM with `systemd-analyze verify`.
    """
    units = sorted((Path(__file__).resolve().parents[2] / "packaging/systemd").glob("*.service"))
    assert units
    for unit in units:
        for line in unit.read_text().splitlines():
            if line.startswith("SetCredential="):
                ident, _, value = line.partition("=")[2].partition(":")
                assert ident and value.strip(), f"{unit.name}: {line!r}"


def test_edge_core_posture_matches_the_packaged_health_contract():
    """Health and daemon startup must describe the same observe-only posture."""
    import json

    from azazel_nexus.edge_package import EDGE_PACKAGE_ROOT, EDGE_UNIT, HEALTH_ARGV
    from azazel_nexus.activation import UnitTier
    from azazel_nexus_runtime.units import UnitKey, UNIT_NAMES

    settings = _settings(EDGE_UNIT)
    environment = dict(value.split("=", 1) for value in settings["Environment"])
    schema = json.loads(
        (REPO_ROOT / "contract/azazel-edge-core/manifest-schema.json").read_text()
    )
    prefix = "startup.observe_only_env."
    posture_keys = {key.removeprefix(prefix) for key in schema["keys"]
                    if key.startswith(prefix)}
    posture = {
        "AZAZEL_DEFENSE_ENFORCE": "false",
        "AZAZEL_DEFENSE_DRY_RUN": "true",
        "AZAZEL_DEFENSE_ENFORCE_LEVEL": "advisory",
        "AZAZEL_DEFENSE_ALLOW_HIGH_IMPACT_AUTO": "false",
    }
    assert posture_keys == posture.keys()
    assert {key: value for key, value in environment.items()
            if key.startswith("AZAZEL_DEFENSE_") and key != "AZAZEL_DEFENSE_RELEASE_LEDGER"} == posture
    assert settings["ExecStart"] == [str(EDGE_PACKAGE_ROOT / HEALTH_ARGV[0])]
    assert settings["ExecStart"] == ["/opt/azazel/edge-core/bin/azazel-edge-core"]
    assert environment["AZAZEL_FORWARD_AI"] == "true"
    assert environment["AZAZEL_AI_SOCKET"] == "/var/lib/azazel/run/edge-intake/edge-intake.sock"
    # Edge's own JSONL copy is unbounded; the intake keeps the bounded record.
    assert environment["AZAZEL_FORWARD_LOG"] == "false"
    assert "AZAZEL_NORMALIZED_EVENT_LOG" not in environment
    assert environment["AZAZEL_DEFENSE_RELEASE_LEDGER"] == "/var/lib/azazel/edge-core/release-ledger.json"
    assert environment["AZAZEL_REDIRECT_POLICY_PATH"] == str(EDGE_PACKAGE_ROOT / "config/redirect_policy.yaml")
    assert environment["AZAZEL_EVE_PATH"] == "/var/log/suricata/eve.json"
    # Optional, so a host without Suricata yet still starts the unit.
    assert settings["ReadOnlyPaths"] == ["-/var/log/suricata"]
    # It owns nothing under /run: a RuntimeDirectory would be chowned to it
    # and removed on stop; the intake socket lives under /var/lib/azazel/run.
    assert "RuntimeDirectory" not in settings
    assert settings["PrivateNetwork"] == ["yes"]
    # Edge's detection is weighted ahead of every other unit under load.
    assert settings["CPUWeight"] == ["400"]
    assert settings["ReadWritePaths"] == ["/var/lib/azazel/edge-core"]
    assert settings["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert settings["CapabilityBoundingSet"] == [""]
    assert settings["AmbientCapabilities"] == [""]
    assert settings["IPAddressDeny"] == ["any"]
    assert settings["User"] == ["azedge"]
    assert "SupplementaryGroups" not in settings
    assert "AZAZEL_DEFENSE_ENFORCE=true" not in _unit(EDGE_UNIT)
    assert "EnvironmentFile" not in settings
    spec = next(spec for spec in LAYOUT if spec.path == "/var/lib/azazel/edge-core")
    assert (spec.owner, spec.mode) == ("azedge", 0o700)
    definition = next(definition for definition in CORE_UNITS if definition.name == EDGE_UNIT)
    assert definition.tier is UnitTier.EDGE_BASELINE
    assert UNIT_NAMES[UnitKey.EDGE_CORE] == EDGE_UNIT


# -- the Edge probe boot preflight (#206 P5, design E1) ---------------------


def _preflight():
    return next(p for p in UNGOVERNED_PROFILES if p.unit == EDGE_PROBE_PREFLIGHT_UNIT)


def _probed():
    return next(p for p in PROFILES if p.unit == "azazel-edge-probed.service")


def test_the_only_ungoverned_helpers_are_the_preflight_and_observation_watch():
    assert [p.unit for p in UNGOVERNED_PROFILES] == [
        EDGE_PROBE_PREFLIGHT_UNIT, "azazel-observation-watch.service",
        "azazel-gateway-observation-watch.service", "azazel-edge-gateway-source.service"]
    # The operator observers (U2) are not governed and not enabled either:
    # each is started by its own timer, which an operator enables.
    from azazel_nexus_runtime.hardening import OBSERVER_PROFILES

    assert [p.unit for p in OBSERVER_PROFILES] == ["azazel-units-observe.service",
                                                   "azazel-noc-observe.service"]
    # The read-only UI (U5) is not governed either and is not enabled: an
    # operator enables its socket.
    from azazel_nexus_runtime.hardening import UI_PROFILES

    assert [p.unit for p in UI_PROFILES] == ["azazel-ui.service"]
    # Nor is the console's operations service (ADR-0028).
    from azazel_nexus_runtime.hardening import OPS_PROFILES

    assert [p.unit for p in OPS_PROFILES] == ["azazel-opsd.service"]
    # Nor is the re-commissioning helper (ADR-0031 P1), started only by az-opsd.
    from azazel_nexus_runtime.hardening import RECOMMISSION_PROFILES

    assert [p.unit for p in RECOMMISSION_PROFILES] == ["azazel-recommission@.service"]
    assert ALL_PROFILES == (PROFILES + UNGOVERNED_PROFILES
                            + OBSERVER_PROFILES + UI_PROFILES + OPS_PROFILES
                            + RECOMMISSION_PROFILES)


def test_the_probe_preflight_is_not_governed_anywhere():
    """Not in the controller's lists, so a pass never masks or unmasks it."""

    from azazel_nexus.activation import ACTIVATION_CONTROLLER_UNIT as controller
    from azazel_nexus_runtime.hardening import governed_units
    from azazel_nexus_runtime.units import UNIT_NAMES

    assert EDGE_PROBE_PREFLIGHT_UNIT not in {d.name for d in CORE_UNITS}
    assert EDGE_PROBE_PREFLIGHT_UNIT not in governed_units()
    assert EDGE_PROBE_PREFLIGHT_UNIT not in UNIT_NAMES.values()
    assert EDGE_PROBE_PREFLIGHT_UNIT not in {p.unit for p in PROFILES}
    assert EDGE_PROBE_PREFLIGHT_UNIT != controller


def test_the_probe_preflight_runs_only_the_fixed_probe_binary_as_azprobe():
    settings = _settings(EDGE_PROBE_PREFLIGHT_UNIT)
    assert settings["ExecStart"] == ["/usr/libexec/azazel/az-edge-probed"]
    assert settings["ExecStart"] == _settings("azazel-edge-probed.service")["ExecStart"]
    assert settings["User"] == ["azprobe"]
    assert settings["Type"] == ["oneshot"]
    for key in ("ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost",
                "ExecReload", "ExecCondition", "Group", "SupplementaryGroups",
                "Environment", "EnvironmentFile", "LoadCredential",
                "SetCredential", "RuntimeDirectory"):
        assert key not in settings, f"the preflight unexpectedly sets {key}"


def test_the_probe_preflight_is_read_only_with_the_probe_sandbox():
    """Same sandbox as the governed probe: AF_UNIX only, no addresses, one leaf."""

    preflight, probed = _preflight(), _probed()
    for field in ("executable", "account", "address_families", "read_write_paths",
                  "optional_read_write_paths", "supplementary_groups",
                  "capability_bounding_set", "unit_type",
                  "default_dependencies"):
        assert getattr(preflight, field) == getattr(probed, field), field
    # The governed probe waits for its grant marker; the ungoverned preflight
    # runs before the pass, when no marker can exist, so it has no condition.
    assert preflight.conditions == ()
    settings = _settings(EDGE_PROBE_PREFLIGHT_UNIT)
    assert settings["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert settings["IPAddressDeny"] == ["any"]
    assert "IPAddressAllow" not in settings
    assert settings["ReadWritePaths"] == ["/var/lib/azazel/run/edge-probe"]
    for key, value in SHARED_HARDENING:
        assert settings.get(key) == [value], key
    probed_settings = _settings("azazel-edge-probed.service")
    for key in [key for key, _ in SHARED_HARDENING] + ["RestrictAddressFamilies",
                                                        "ReadWritePaths", "User"]:
        assert settings[key] == probed_settings[key], key


def test_the_governed_probe_orders_after_edge_core_without_pulling_it_in():
    settings = _settings("azazel-edge-probed.service")
    assert settings["After"] == [ACTIVATION_CONTROLLER_UNIT, "azazel-edge-core.service"]
    assert settings["Requires"] == [ACTIVATION_CONTROLLER_UNIT]
    for key in ("BindsTo", "Wants", "Requisite", "PartOf"):
        assert key not in settings


def test_the_probe_preflight_runs_before_the_controller_and_needs_nothing_of_it():
    settings = _settings(EDGE_PROBE_PREFLIGHT_UNIT)
    assert settings["Before"] == [ACTIVATION_CONTROLLER_UNIT]
    for key in ("After", "Requires", "BindsTo", "Wants", "Requisite", "PartOf",
                "Conflicts"):
        assert key not in settings, f"the preflight sets {key}"
    assert settings["WantedBy"] == ["multi-user.target"]
    assert settings["TimeoutStartSec"] == ["60s"]
    # Ordered before the controller, so its result is from this boot when the
    # pass reads it; nothing it does is a precondition of the pass.
    assert "azazel-edge-probe-preflight" not in _unit(ACTIVATION_CONTROLLER_UNIT)


# -- privileges no unit may take ------------------------------------------


def _profile(unit):
    return next(p for p in PROFILES if p.unit == unit)


@pytest.mark.parametrize("unit", ["azazel-mio-entryd.service", "azazel-edge-intaked.service"])
@pytest.mark.parametrize("capability", ["CAP_NET_ADMIN", "CAP_SYS_ADMIN"])
def test_no_unit_can_take_net_admin_or_sys_admin(unit, capability):
    from dataclasses import replace

    with pytest.raises(ValueError, match=capability):
        replace(_profile(unit), capability_bounding_set=(capability,))


@pytest.mark.parametrize("unit", ["azazel-mio-entryd.service", "azazel-edge-intaked.service",
                                  "azazel-edge-core.service"])
def test_only_the_controller_may_run_as_root(unit):
    from dataclasses import replace

    with pytest.raises(ValueError, match="would run as root"):
        replace(_profile(unit), account="root", address_families=("AF_UNIX",))


def test_gateway_capture_uses_packet_socket_without_an_internet_address_family():
    settings = _settings("azazel-edge-gateway-source.service")
    assert settings["RestrictAddressFamilies"] == ["AF_UNIX AF_NETLINK AF_PACKET"]
    assert settings["CapabilityBoundingSet"] == settings["AmbientCapabilities"] == ["CAP_NET_RAW"]
    assert settings["IPAddressDeny"] == ["any"]
    assert "IPAddressAllow" not in settings
    assert _settings("azazel-edge-gateway.service")["RestrictAddressFamilies"] == ["AF_UNIX"]
