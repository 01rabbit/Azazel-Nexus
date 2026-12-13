"""What each daemon may be, declared once and rendered into its unit (#42).

Issue #36's fourth boundary: **not every daemon is root.** A design where all
four run as root is one where least privilege is a comment, and the only
thing standing between a bug in the netlink parser and the whole host is that
the parser has no bug.

| Daemon | Account | Address families | Capabilities |
| --- | --- | --- | --- |
| `az-commissiond` | `azcommission` | `AF_UNIX AF_NETLINK` | none |
| `az-auditd` | `azaudit` | `AF_UNIX` | none |
| `az-watchdog` | `azwatch` | `AF_UNIX` | none |
| `az-activated` | `root` | `AF_UNIX AF_NETLINK` | `CAP_DAC_READ_SEARCH` only |
| `az-opsd` | `azops` | `AF_UNIX AF_NETLINK` | `CAP_NET_ADMIN` only (ADR-0028 network roles, bandwidth on `br0`) |

`az-commissiond` reads `IFLA_PERM_ADDRESS` over a route netlink socket, which
needs no `CAP_NET_ADMIN` and no internet address family. It therefore gets
neither. Activation also rechecks that read-only inventory before consuming
full commissioning evidence; its capability bounding set is exactly
CAP_DAC_READ_SEARCH (to read the audit state and reach the operator-group
sockets, with supplementary group azazel-operator) and no internet family
is added. `az-activated` is the root-account exception:
unmasking a unit means writing under `/etc/systemd/system`, and isolating
that in one daemon is what makes the other three unprivileged.

## The units are generated from this table

`render_unit` produces the file, and `tests/unit/test_runtime_hardening.py`
asserts the committed files are exactly what it produces. A hardening setting
in a unit file that this table does not declare, or one declared here and
missing from the file, fails.

Hand-edited unit files drift. A generated one that nothing compares against
drifts silently, which is worse, so the comparison is the point rather than
the generation.

## What this proves, and what it does not

It proves the distribution is internally consistent: the units say what the
declaration says, the installer creates what the layout declares, and the
accounts each daemon needs are the accounts it is given.

It proves **nothing about what the operating system enforces**. Whether
systemd honours `RestrictAddressFamilies`, whether `IPAddressDeny=any`
actually blocks a socket, whether an unprivileged account is refused
`systemctl unmask` -- those are `HG-01` and `HG-02` in
`docs/hardware-gates.md`, and no CI run touches them.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Mapping, Sequence

from azazel_nexus.activation import (
    ACTIVATION_CONTROLLER_UNIT,
    CORE_UNITS,
)

from azazel_nexus.layout import LAYOUT
from azazel_nexus_runtime.launch_environment import BOOTSTRAP_UNSET_ENVIRONMENT
from azazel_nexus_runtime.activation_markers import grant_marker_path
from azazel_nexus_runtime.observation_ticket import EDGE_UNIT, TICKET_PATH, WATCH_UNIT
from azazel_nexus_runtime.ops_contract import (
    OPS_SOCKET as OPS_LISTEN_STREAM,
    OPS_STATE_DIRECTORY,
)
from azazel_nexus_runtime import decoy_contract as decoy
from azazel_nexus_runtime.recommission_contract import (
    HELPER_EXECUTABLE as RECOMMISSION_EXECUTABLE,
    HELPER_TEMPLATE as RECOMMISSION_UNIT,
    OUTPUT_DIRECTORY as RECOMMISSION_OUTPUT,
)

__all__ = [
    "ALL_PROFILES",
    "EDGE_PROBE_PREFLIGHT_UNIT",
    "GRANT_MARKER_UNITS",
    "PROFILES",
    "UNGOVERNED_PROFILES",
    "SHARED_HARDENING",
    "ServiceProfile",
    "SYSTEM_ACCOUNTS",
    "UI_LISTEN_STREAM",
    "UI_LOGIN_DIRECTORY",
    "UI_PROFILES",
    "UI_SOCKET",
    "UI_UNIT",
    "packaged_unit_files",
    "render_ui_socket",
    "render_unit",
    "OBSERVER_PROFILES",
    "OBSERVER_SERVICE_UNITS",
    "OBSERVER_UNIT_FILES",
    "OPS_PROFILES",
    "OPS_SOCKET",
    "OPS_UNIT",
    "RECOMMISSION_PROFILES",
    "RECOMMISSION_UNIT",
    "ROOT_UNITS",
    "render_observer_timer",
    "render_ops_socket",
    "render_decoy_socket",
    "DECOY_UNIT_FILES",
]

#: The operator observers (U2): oneshot units that only read and write one
#: operator-readable snapshot, each started by its own timer. Not governed,
#: never masked or enabled by the installer, required and bound to by
#: nothing, so stopping one (or its timer) stops nothing else.
UNITS_OBSERVE_UNIT = "azazel-units-observe.service"
UNITS_OBSERVE_TIMER = "azazel-units-observe.timer"
NOC_OBSERVE_UNIT = "azazel-noc-observe.service"
NOC_OBSERVE_TIMER = "azazel-noc-observe.timer"
OBSERVER_SERVICE_UNITS = (UNITS_OBSERVE_UNIT, NOC_OBSERVE_UNIT)

#: Applied to every unit, with no per-daemon exceptions.
#:
#: Ordered, because the rendered file is compared byte for byte against the
#: committed one and a set would render differently on different runs.
SHARED_HARDENING: tuple[tuple[str, str], ...] = (
    ("NoNewPrivileges", "yes"),
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    ("PrivateTmp", "yes"),
    ("PrivateDevices", "yes"),
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectControlGroups", "yes"),
    ("RestrictNamespaces", "yes"),
    ("RestrictSUIDSGID", "yes"),
    ("LockPersonality", "yes"),
    ("MemoryDenyWriteExecute", "yes"),
    ("SystemCallArchitectures", "native"),
    ("SystemCallFilter", "@system-service"),
    # Empty on purpose. A bounding set is what a daemon may ever acquire, and
    # none of these needs anything: the one that talks to the kernel does it
    # over a route netlink socket, which is a read.
    ("CapabilityBoundingSet", ""),
    ("AmbientCapabilities", ""),
    # Nothing here listens on a network. The static scan proves the code has
    # no such path; this is the same statement to the service manager, which
    # is the half that would stop one if it appeared.
    ("IPAddressDeny", "any"),
    ("UMask", "0027"),
)

#: The read-only operator UI (U5, docs/operator-ui.md): its service, the
#: socket systemd listens on for it, and the one leaf it writes (the
#: operator-readable login code). Not governed by the activation controller,
#: never masked, never enabled by the installer (`disable` in the preset).
GATEWAY_UNIT = "azazel-edge-gateway.service"
GATEWAY_WATCH = "azazel-gateway-observation-watch.service"
GATEWAY_SOURCE = "azazel-edge-gateway-source.service"

UI_UNIT = "azazel-ui.service"
UI_SOCKET = "azazel-ui.socket"
UI_LISTEN_STREAM = "127.0.0.1:8443"
UI_LOGIN_DIRECTORY = "/var/lib/azazel/run/ui-login"

#: The operations service behind the console (ADR-0028): its service and the
#: Unix socket systemd listens on for it. Not governed, never masked, never
#: enabled by the installer (`disable` in the preset).
OPS_UNIT = "azazel-opsd.service"
OPS_SOCKET = "azazel-opsd.socket"
#: The operator's M.I.O. settings (ADR-0028 D6 c): az-opsd writes, the advice
#: unit reads through its own group; the settings only narrow the root-owned
#: pins (`mio_model_settings`).
OPS_MIO_SETTINGS = "/var/lib/azazel/state/mio-settings"

#: M.I.O. advice (ADR-0030 D3, D6): the one unit allowed an internet address
#: family, `AF_INET` only, and only towards the model host on `127.0.0.1`
#: (`IPAddressAllow=localhost`, rendered from the pinned profile). Governed:
#: it starts only when the signed lease names it (D7).
MIO_ADVICE_UNIT = "azazel-mio-advised.service"
MIO_ADVICE_ACCOUNT = "azmioadvice"
MIO_ADVICE_STATE = "/var/lib/azazel/state/mio-advice"
MIO_ADVICE_STATUS = "/var/lib/azazel/run/mio-advice-status"
#: The read-only UI's copy of the advice snapshot (ADR-0007, ADR-0030 D9).
MIO_ADVICE_UI = "/var/lib/azazel/run/ui-read/mio-advice"
#: ADR-0030 Q3 (owner, 2026-12-12): the explainer's copy of its recent
#: snapshot for the advice unit, in a leaf whose setgid group only the advice
#: unit carries. Not `azazel-operator`.
MIO_ADVICE_RECENT = "/var/lib/azazel/run/incident-recent-advice"
MIO_ADVICE_RECENT_GROUP = "azincident-recent"

#: Keys no profile may put in `ServiceProfile.extra`: every shared key, and the
#: identity, capability, address-family, system-call and path settings the
#: declaration renders from its own fields. Not
#: `ReadOnlyPaths=`: it narrows, and a profile may state it in `extra`.
_RESERVED_EXTRA_KEYS = frozenset({key for key, _ in SHARED_HARDENING}) | {
    "User", "Group", "SupplementaryGroups", "DynamicUser", "ExecStart",
    "CapabilityBoundingSet", "AmbientCapabilities", "SystemCallFilter",
    "RestrictAddressFamilies", "ReadWritePaths",
    "InaccessiblePaths", "BindPaths", "BindReadOnlyPaths",
    # No unit carries an allowance in `extra`; IPAddressDeny=any stands
    # alone, except the M.I.O. advice unit's `localhost`, which `render_unit`
    # writes from its pinned profile (ADR-0030 D6).
    "IPAddressAllow",
    # A second program in a unit is a declaration too: no unit names one.
    "ExecStop", "ExecStopPost", "ExecStartPost", "ExecReload",
    # No unit names an LSM profile.
    "AppArmorProfile",
}


@dataclass(frozen=True)
class ServiceProfile:
    """One daemon, and everything its unit says about what it may be."""

    unit: str
    executable: str
    account: str
    description: str
    documentation: str
    address_families: tuple[str, ...]
    read_write_paths: tuple[str, ...]
    #: Writable when present, rendered `ReadWritePaths=-PATH`. Only for a leaf
    #: the daemon can run without: a runtime upgraded without re-running
    #: install.sh lacks it, and a plain entry would fail the unit's namespace
    #: setup (226/NAMESPACE) before the daemon could log and carry on.
    optional_read_write_paths: tuple[str, ...] = ()
    after: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    binds_to: tuple[str, ...] = ()
    unit_type: str = "notify"
    #: Empty (the default) for a unit that owns nothing under /run. systemd
    #: chowns a runtime directory to the unit's user and removes it on stop,
    #: which a unit that owns nothing there has no business doing. A unit that
    #: does own something there names its own leaf, never the bare `azazel` (#206 P6): when that
    #: name was shared, the controller -- which sends READY and exits within
    #: milliseconds -- removed `/run/azazel` exactly as the granted loop units
    #: ordered after it set up their execution directories, and they failed
    #: with 233/RUNTIME_DIRECTORY. For a nested name systemd creates the
    #: parents root-owned 0755 and removes only the leaf on stop.
    runtime_directory: str = ""
    runtime_directory_mode: str = "0750"
    extra: tuple[tuple[str, str], ...] = ()
    rationale: str = ""
    #: No unit is a network-reaching service or a model host any more: the
    #: artifact fetcher and the local model host left with ADR-0016, and the
    #: `is_artifact_fetcher` and `is_model_host` fields with them. No unit is
    #: allowed an internet address family (checked below).
    #: Extra systemd unit conditions, rendered in declaration order.
    conditions: tuple[tuple[str, str], ...] = ()
    default_dependencies: bool = True
    before: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    #: Explicit supplementary groups for the controller and trust publisher.
    supplementary_groups: tuple[str, ...] = ()
    #: Capability bounding set override; empty means the shared empty set.
    #: AmbientCapabilities stays empty for every unit (uid 0 gains the
    #: bounding-set capabilities on exec) except two non-root units pinned
    #: by name in `render_unit`: the gateway capture (`CAP_NET_RAW`) and the
    #: operations service (`CAP_NET_ADMIN`, ADR-0028).
    capability_bounding_set: tuple[str, ...] = ()
    #: `WantedBy=` of the `[Install]` section: `multi-user.target`, or empty
    #: for the units listed in `__post_init__` that have no `[Install]`.
    wanted_by: tuple[str, ...] = ("multi-user.target",)

    def __post_init__(self) -> None:
        # The operator observers (U2, U3) are started by their own timers,
        # and the read-only UI service (U5) only when its socket is connected
        # to (an operator enables the socket, never the service): none of
        # them has an [Install] section; nothing else may lack one.
        no_install = (self.unit in OBSERVER_SERVICE_UNITS
                      or self.unit in (UI_UNIT, OPS_UNIT, WATCH_UNIT, GATEWAY_WATCH,
                                       GATEWAY_SOURCE, RECOMMISSION_UNIT))
        if self.wanted_by != (() if no_install else ("multi-user.target",)):
            raise ValueError(
                f"{self.unit}: only dependent services and the operator observers "
                "have no [Install] section")
        if not self.address_families:
            raise ValueError(
                f"{self.unit} declares no address family. `AF_UNIX` at least "
                "is required to be reachable at all, and a unit whose families "
                "are unstated inherits whatever systemd's default is"
            )
        # No unit may open an internet socket. The two kinds that once could
        # -- the remote inference transport (ADR-0014) and the artifact
        # fetcher (ADR-0016) -- were removed. The one exception is M.I.O.
        # advice, `AF_INET` towards loopback only (ADR-0030), pinned whole in
        # `_check_mio_advice_unit`.
        overlap = sorted(set(self.address_families) & {"AF_PACKET", "AF_INET", "AF_INET6"})
        if self.unit == MIO_ADVICE_UNIT or self.account == MIO_ADVICE_ACCOUNT:
            self._check_mio_advice_unit()
        elif self.unit == GATEWAY_SOURCE:
            if (self.address_families != ("AF_UNIX", "AF_NETLINK", "AF_PACKET")
                    or self.capability_bounding_set != ("CAP_NET_RAW",)
                    or self.account != "azgatewaycapture"):
                raise ValueError("gateway source requires the fixed capture sandbox")
        elif self.unit == decoy.SURICATA_UNIT:
            # ADR-0029 D4: the WAN Suricata reads packets; pinned whole below.
            if overlap != ["AF_PACKET"]:
                raise ValueError(f"{self.unit} takes AF_PACKET and no internet family")
        elif overlap:
            raise ValueError(
                f"{self.unit} would be allowed {overlap}. Nothing in this "
                "product listens on a network or fetches from one, and a "
                "daemon that could open an internet socket makes "
                "`IPAddressDeny=any` the only thing standing between it and one"
            )
        # No unit holds CAP_SYS_ADMIN: nothing in this product creates a
        # namespace. CAP_NET_ADMIN is held by the operations service for the
        # network roles an operator assigns (ADR-0028 D3, pinned in
        # `_check_ops_unit`) and by two parts of the Edge-directed decoy
        # (ADR-0029 D4, pinned in `_check_decoy_unit`): its table and delay,
        # and the WAN Suricata's packet ring.
        net_admin = (decoy.SHAPE_UNIT, decoy.SURICATA_UNIT)
        held = sorted(set(self.capability_bounding_set) & (
            {"CAP_SYS_ADMIN"} if self.unit in net_admin else {"CAP_SYS_ADMIN", "CAP_NET_ADMIN"}))
        if held and not (self.unit == OPS_UNIT and self.account == "azops"
                         and self.capability_bounding_set == ("CAP_NET_ADMIN",)):
            raise ValueError(f"{self.unit}: {held} is held by no unit")
        if self.unit == UI_UNIT:
            self._check_ui_unit()
        if self.unit == OPS_UNIT or self.account == "azops":
            self._check_ops_unit()
        if self.unit == RECOMMISSION_UNIT:
            self._check_recommission_unit()
        if self.unit in decoy.DECOY_UNITS or self.account in decoy.DECOY_ACCOUNTS:
            self._check_decoy_unit()
        # `extra` renders before the shared lines, so a shared key, an
        # identity, a capability or a path setting placed there would sit
        # beside the declared one and loosen or contradict it (systemd
        # merges or resets list settings). Each has its own field or is
        # shared.
        restated = sorted({key for key, _ in self.extra} & _RESERVED_EXTRA_KEYS)
        if restated:
            raise ValueError(
                f"{self.unit} states {restated} in extra; those come only "
                "from the declaration's own fields and the shared hardening"
            )
        declared = {spec.path for spec in LAYOUT} | {
            "/etc/systemd/system", "/run/systemd/system.control",
            "/run/azazel-nexus-bootstrap", "/run/azazel-activation",
        }
        if any(path.removeprefix("-").rstrip("/") == "/run"
               for path in self.read_write_paths + self.optional_read_write_paths):
            raise ValueError(f"{self.unit}: /run itself is not a declared writable path")
        if ("/run/systemd/system.control" in self.read_write_paths
                and self.unit != ACTIVATION_CONTROLLER_UNIT):
            raise ValueError("bootstrap overlay is writable only by the activation controller")
        if (("/run/azazel-activation" in self.read_write_paths
                or "/run/azazel-activation" in self.optional_read_write_paths)
                and self.unit != ACTIVATION_CONTROLLER_UNIT):
            raise ValueError(
                "grant markers are writable only by the activation controller")
        if ("/run/azazel-gateway-source-proof" in
                self.read_write_paths + self.optional_read_write_paths
                and self.unit != GATEWAY_SOURCE):
            raise ValueError("gateway capture proof is writable only by the capture supervisor")
        outside = sorted((set(self.read_write_paths)
                          | set(self.optional_read_write_paths)) - declared)
        if outside:
            raise ValueError(
                f"{self.unit} would write to {outside}, which the filesystem "
                "layout does not declare. A writable path nobody declared is a "
                "path nobody set the mode or the owner of"
            )
        # root is the controller's, and no other unit's:
        # another root unit is a diff a reviewer sees, not a profile that
        # quietly chose an account.
        if self.account == "root" and self.unit not in ROOT_UNITS:
            raise ValueError(
                f"{self.unit} would run as root; only {', '.join(ROOT_UNITS)} do"
            )
        if self.account == "root" and self.unit == RECOMMISSION_UNIT:
            self._check_recommission_unit()
    def _check_mio_advice_unit(self) -> None:
        """M.I.O. advice (ADR-0030 D6), pinned whole.

        Its own account (`azmioadvice`), never root, no capability, and
        `AF_UNIX AF_INET` only: `AF_INET` for the model host on
        `127.0.0.1:11434` and nothing else, which `render_unit` states to
        the service manager as `IPAddressAllow=localhost` beside the shared
        `IPAddressDeny=any`. No `AF_INET6`, no `AF_PACKET`, no
        `PrivateNetwork=` (a private namespace has its own loopback, without
        the model host). Two groups: `azincident-recent`, the read-only
        group of the explainer's copy of its recent snapshot (ADR-0030 Q3;
        never `azazel-operator`), and `azknowledge-read` for the Lite read
        socket. It writes its ledger and, optionally, its
        status leaf and the read-only UI's copy of it. Governed: grant marker, after and requiring the
        controller.
        """

        settings = dict(self.extra)
        if (self.unit != MIO_ADVICE_UNIT or self.account != MIO_ADVICE_ACCOUNT
                or self.address_families != ("AF_UNIX", "AF_INET")
                or self.capability_bounding_set
                or self.supplementary_groups != (MIO_ADVICE_RECENT_GROUP, "azknowledge-read")
                or "PrivateNetwork" in settings):
            raise ValueError(
                f"{MIO_ADVICE_UNIT} runs as {MIO_ADVICE_ACCOUNT} with no capability, "
                f"AF_UNIX AF_INET only, the groups {MIO_ADVICE_RECENT_GROUP} and "
                "azknowledge-read, and the host's loopback; nothing else runs as it")
        if (self.read_write_paths != (MIO_ADVICE_STATE,)
                or self.optional_read_write_paths != (MIO_ADVICE_STATUS, MIO_ADVICE_UI)
                or self.runtime_directory):
            raise ValueError(f"{self.unit} writes only its ledger, its status leaf and the UI's copy")
        if (self.after != (ACTIVATION_CONTROLLER_UNIT,)
                or self.requires != (ACTIVATION_CONTROLLER_UNIT,)
                or self.conditions != _grant_condition(MIO_ADVICE_UNIT)
                or self.binds_to or self.before or self.conflicts):
            raise ValueError(f"{self.unit} is governed: its grant marker and the controller only")

    def _check_ui_unit(self) -> None:
        """The operator UI (U5), pinned whole.

        Its own account (`azui`) with no supplementary group at all -- not
        `azazel-operator`, not a daemon's socket group. The one daemon socket
        it reaches is the operations service's (ADR-0028), and it reaches it
        through its own primary group: `azazel-opsd.socket` is
        `azops:azui 0660` in a `root:azui 0710` directory, `azui` is a group
        no other account joins, and `az-opsd` refuses every peer uid but
        `azui`'s. So ADR-0028 needed no change to this pin: still no
        supplementary group, no capability, `AF_UNIX` only and
        `PrivateNetwork=yes` (the ops socket is a path socket, which a
        private network namespace does not hide). It accepts on the loopback
        socket systemd passes (`UI_SOCKET`) and can open no internet socket.
        It writes only the login-code leaf. It requires only its own socket,
        is not governed (no grant marker), and has no `[Install]` section.
        """

        settings = dict(self.extra)
        if (self.account != "azui" or self.supplementary_groups
                or self.capability_bounding_set or self.address_families != ("AF_UNIX",)
                or settings.get("PrivateNetwork") != "yes"):
            raise ValueError(
                f"{self.unit} runs as azui with no supplementary group, no "
                "capability, AF_UNIX only and PrivateNetwork=yes")
        if (self.read_write_paths != (UI_LOGIN_DIRECTORY,)
                or self.optional_read_write_paths or self.runtime_directory):
            raise ValueError(f"{self.unit} writes only {UI_LOGIN_DIRECTORY}")
        if (self.after != (UI_SOCKET,) or self.requires != (UI_SOCKET,)
                or self.binds_to or self.before or self.conflicts or self.conditions
                or self.wanted_by or not self.default_dependencies):
            raise ValueError(
                f"{self.unit} is after and requires {UI_SOCKET} only, has no "
                "grant marker and no [Install] section")

    def _check_ops_unit(self) -> None:
        """The operations service (ADR-0028 D2, D3), pinned whole.

        Its own account (`azops`), never root, with no supplementary group.
        `RestartUnit` of a fixed list is systemd's polkit decision for
        `azops`, not a capability of the process. Its one capability is
        `CAP_NET_ADMIN` (bounding and ambient, nothing else), for the network
        role verbs: `ip link set ... master/nomaster/up` and `nft -f -` on
        the gateway's own two tables (`ops_netroles`), and `tc` on the
        protected LAN's bridge `br0` only for the bandwidth limits an
        operator set (`ops_bandwidth`, D8). Those talk to the
        kernel over netlink and act on the host's interfaces, so the unit
        has `AF_UNIX AF_NETLINK` and no `PrivateNetwork=` (a private
        namespace would hide the interfaces); `IPAddressDeny=any` still
        stands and no internet family is allowed. It writes only its state
        leaf (the ledger and the pending network apply) and, optionally, the
        operator's M.I.O. settings leaf (`OPS_MIO_SETTINGS`, read by the
        advice unit; the settings only narrow the root-owned pins). It requires only
        its own socket (`OPS_SOCKET`), is not governed (no grant marker),
        and has no `[Install]` section.
        """

        settings = dict(self.extra)
        if (self.unit != OPS_UNIT or self.account != "azops" or self.supplementary_groups
                or self.capability_bounding_set != ("CAP_NET_ADMIN",)
                or self.address_families != ("AF_UNIX", "AF_NETLINK")
                or "PrivateNetwork" in settings):
            raise ValueError(
                f"{OPS_UNIT} runs as azops with no supplementary group, CAP_NET_ADMIN "
                "only, AF_UNIX AF_NETLINK only and the host's network namespace; "
                "azops runs nothing else")
        if (self.read_write_paths != (OPS_STATE_DIRECTORY,)
                or self.optional_read_write_paths != (OPS_MIO_SETTINGS,)
                or self.runtime_directory):
            raise ValueError(
                f"{self.unit} writes only {OPS_STATE_DIRECTORY} and {OPS_MIO_SETTINGS}")
        if (self.after != (OPS_SOCKET,) or self.requires != (OPS_SOCKET,)
                or self.binds_to or self.before or self.conflicts or self.conditions
                or self.wanted_by or not self.default_dependencies):
            raise ValueError(
                f"{self.unit} is after and requires {OPS_SOCKET} only, has no "
                "grant marker and no [Install] section")

    def _check_recommission_unit(self) -> None:
        """The re-commissioning helper (ADR-0031 P1, owner 2026-12-12), pinned whole.

        The second and last root unit. A oneshot template whose one argument
        is the instance name (`%i`), which the program checks against
        `recommission_contract.STEPS` and polkit lets `azops` start for
        exactly those names. No shell, no other program, no `ExecStartPre`
        or `ExecStop*`, no `[Install]` section: it starts only when `az-opsd`
        asks, never at boot. `AF_UNIX AF_NETLINK` (the commissioning
        inventory reads links over netlink) and no internet family. The
        capabilities are what the terminal procedure's commissioning,
        activation and trust-enrollment code needs as root, and nothing
        that reaches the network, the kernel's modules or a namespace: no
        `CAP_SYS_ADMIN`, no `CAP_NET_ADMIN`. It writes the node
        configuration and state trees the terminal procedure writes, and its
        own tmpfs output leaf; not the systemd tree, the bootstrap overlay
        or the grant markers (the controller's).
        """

        settings = dict(self.extra)
        if (self.unit != RECOMMISSION_UNIT or self.account != "root"
                or self.executable != f"{RECOMMISSION_EXECUTABLE} %i"
                or self.unit_type != "oneshot"
                or self.address_families != ("AF_UNIX", "AF_NETLINK")
                or self.capability_bounding_set != RECOMMISSION_CAPABILITIES
                or self.supplementary_groups or "PrivateNetwork" in settings):
            raise ValueError(
                f"{RECOMMISSION_UNIT} is the fixed root oneshot {RECOMMISSION_EXECUTABLE} %i, "
                "AF_UNIX AF_NETLINK only, with its pinned capabilities and no group")
        if (self.read_write_paths != ("/etc/azazel", "/var/lib/azazel", RECOMMISSION_OUTPUT)
                or self.optional_read_write_paths or self.runtime_directory):
            raise ValueError(f"{self.unit} writes the node's configuration and state "
                             f"trees and {RECOMMISSION_OUTPUT} only")
        if (self.wanted_by or self.requires or self.binds_to or self.before
                or self.conflicts or self.conditions or not self.default_dependencies):
            raise ValueError(f"{self.unit} has no [Install] section and depends on nothing")
        if any(key.startswith("Exec") for key in settings):
            raise ValueError(f"{self.unit} runs its one program and no other (no Exec* in extra)")

    def _check_decoy_unit(self) -> None:
        """The Edge-directed decoy's four services (ADR-0029 D3, D4), each pinned whole.

        One account per part, and each account runs only its part. None is
        root and none holds `CAP_SYS_ADMIN`.

        - `azazel-decoy.service` (`azlure`): no capability, `AF_UNIX` only,
          `PrivateNetwork=yes`. It accepts on the two sockets systemd passes
          (`Sockets=`) and can open nothing. It writes only its records and
          its state leaf (the SSH host key).
        - `azazel-decoy-shape.service` (`azdecoyshape`): `CAP_NET_ADMIN` only,
          bounding and ambient, `AF_UNIX AF_NETLINK`, in the host's network
          namespace (it changes the host's ruleset and the WAN qdisc). It
          writes only its runtime directory.
        - `azazel-wan-suricata.service` (`azwanids`): `CAP_NET_RAW
          CAP_NET_ADMIN`, bounding and ambient, `AF_UNIX AF_NETLINK
          AF_PACKET`, no internet family. It writes its runtime directory and
          its EVE leaf.
        - `azazel-decoy-evidence.service` (`azdecoyproof`): no capability,
          `AF_UNIX` only, `PrivateNetwork=yes`; it reads world-readable
          procfs and writes only its runtime directory.

        Each is governed (a grant marker, `Requires=` and `After=` on the
        controller) and requires the shaping unit, which holds the table and
        the delay they depend on; the decoy also requires its sockets.
        """

        settings = dict(self.extra)
        pins = {
            decoy.DECOY_UNIT: (decoy.DECOY_ACCOUNT, (), ("AF_UNIX",), True,
                               (decoy.RECORDS_DIRECTORY, decoy.STATE_DIRECTORY), ""),
            decoy.SHAPE_UNIT: (decoy.SHAPE_ACCOUNT, ("CAP_NET_ADMIN",),
                               ("AF_UNIX", "AF_NETLINK"), False, (), "azazel-decoy-shape"),
            decoy.SURICATA_UNIT: (decoy.SURICATA_ACCOUNT, ("CAP_NET_RAW", "CAP_NET_ADMIN"),
                                  ("AF_UNIX", "AF_NETLINK", "AF_PACKET"), False,
                                  (decoy.SURICATA_STATE,), "azazel-wan-suricata"),
            decoy.EVIDENCE_UNIT: (decoy.EVIDENCE_ACCOUNT, (), ("AF_UNIX",), True, (),
                                  "azazel-decoy-evidence"),
        }
        if self.unit not in pins:
            raise ValueError(f"{self.account} runs only its own decoy part")
        account, capabilities, families, private, writes, runtime = pins[self.unit]
        if (self.account != account or self.supplementary_groups
                or self.capability_bounding_set != capabilities
                or self.address_families != families
                or (settings.get("PrivateNetwork") == "yes") != private
                or ("PrivateNetwork" in settings and not private)):
            raise ValueError(
                f"{self.unit} runs as {account} with exactly {capabilities or 'no capability'}, "
                f"{' '.join(families)} and PrivateNetwork={'yes' if private else 'unset'}")
        # The decoy also writes the UI's counts-only copy (owner decision 2026-12-13).
        optional = ((decoy.UI_COPY_DIRECTORY, decoy.INTAKE_DIRECTORY)
                    if self.unit == decoy.DECOY_UNIT else ())
        if (self.read_write_paths != writes or self.optional_read_write_paths != optional
                or self.runtime_directory != runtime):
            raise ValueError(f"{self.unit} writes only its own leaves")
        required = [ACTIVATION_CONTROLLER_UNIT]
        if self.unit != decoy.SHAPE_UNIT:
            required.append(decoy.SHAPE_UNIT)
        if self.unit == decoy.DECOY_UNIT:
            required += list(decoy.DECOY_SOCKETS)
        if (list(self.requires) != required or list(self.after) != required
                or self.binds_to or self.before or self.conflicts
                or self.conditions != _grant_condition(self.unit)
                or self.wanted_by != ("multi-user.target",) or not self.default_dependencies):
            raise ValueError(
                f"{self.unit} is governed: its grant marker, the controller and "
                "the shaping unit, nothing else")
        if self.unit == decoy.DECOY_UNIT and settings.get("Sockets") != " ".join(
                decoy.DECOY_SOCKETS):
            raise ValueError(f"{self.unit} answers only the sockets systemd passes it")


#: The governed units that start only with this boot's grant marker (#206
#: §5): the loop units, and the watchdog -- the other `Requires=` dependent
#: of the controller (the fetcher and the local model host were the others
#: until ADR-0016) -- for which no pass writes a marker, so the controller's READY can never release a stale
#: queued start of theirs. Not auditd or commissiond: the supporting-only
#: bootstrap starts those and writes no marker; they stay masked on the
#: ordinary path and are bound to the controller (`BindsTo=`).
GRANT_MARKER_UNITS = (
    "azazel-auditd-loop.service",
    "azazel-decoy-evidence.service",
    "azazel-decoy-shape.service",
    "azazel-decoy.service",
    "azazel-edge-core.service",
    "azazel-edge-gateway.service",
    "azazel-edge-intaked.service",
    "azazel-edge-probed.service",
    "azazel-incident-explaind.service",
    "azazel-knowledge-lited.service",
    "azazel-mio-entryd.service",
    "azazel-mio-referenced.service",
    MIO_ADVICE_UNIT,
    "azazel-wan-suricata.service",
    "azazel-watchdog.service",
)


def _grant_condition(unit: str) -> tuple[tuple[str, str], ...]:
    """`ConditionPathExists=` on this boot's grant marker for `unit`."""
    if unit not in GRANT_MARKER_UNITS:
        raise ValueError(f"{unit} is not a grant-marker unit")
    return (("ConditionPathExists", grant_marker_path(unit)),)


#: The commissioning storage mounts the controller is ordered after (#242,
#: docs/commissioning-storage-at-boot.md §4, §5 Q3): the operator-installed
#: LUKS volume at /etc/azazel/commissioning and, on the same device,
#: /var/lib/azazel/secrets. Ordering only -- never `Requires=`, `Wants=`,
#: `BindsTo=` or `RequiresMountsFor=`: storage that is absent, locked or
#: failed must not stop the controller, whose preflight remask is what
#: narrows, and whose pass then refuses because the evidence is not
#: LUKS-backed. `After=` on a mount that does not exist is a no-op.
COMMISSIONING_STORAGE_MOUNTS = (
    "etc-azazel-commissioning.mount",
    "var-lib-azazel-secrets.mount",
)


#: The mission storage mount the controller is ordered after (#251 M-7). The
#: pass's node-health producer checks the `resources` floor
#: (`activation_health` -> `bootstrap_resources.require_bootstrap_resources`
#: -> `resource_assessment.assess_resources`), whose `mission_available_mib`
#: opens `/data`, refuses when it is not a filesystem separate from `/`, and
#: compares its free space with the policy's `min_mission_available_mib`.
#: Without this ordering a `nofail` /data mount could race the pass: a
#: measurement before the mount refuses (fail-closed, but every unit stays
#: withheld for that boot). Ordering only, as for the commissioning storage:
#: never `Requires=`, `Wants=`, `BindsTo=` or `RequiresMountsFor=`, and no
#: controller path setting below /data (which would add an implicit
#: `RequiresMountsFor=`), so an absent, locked or failed /data cannot stop the
#: controller; the pass then refuses the resources floor. How an encrypted
#: mission volume is opened at boot is outside #242 and undecided.
MISSION_STORAGE_MOUNTS = ("data.mount",)


#: Passive ordering on time synchronization (#251 M-1). `time-sync.target` is
#: a passive target. When something pulls it in (an enabled timesyncd does)
#: the controller is ordered after it, but reaching it does not wait for
#: synchronization to complete; only a wait-sync service such as
#: `systemd-time-wait-sync.service` (disabled on Debian 13, not enabled by
#: this package) holds it until the clock is synchronized. Without one the
#: controller does **not** wait for synchronization, and a node without a
#: trustworthy clock can still pass an
#: approval that has expired in real time (docs/activation-observe-baseline.md
#: §10.2). Ordering only: no `Wants=`/`Requires=`, so it never pulls the target
#: in by itself.
TIME_SYNC_TARGET = "time-sync.target"


#: The system bus the controller's close path speaks to systemd through
#: (#324). Every unit operation of the bootstrap containment -- the start
#: fence's Reload, mask, StopUnit, the inactivity and mask observations and
#: the withdrawal -- is a call over `/run/dbus/system_bus_socket`
#: (`systemd_socket.SYSTEM_BUS_SOCKET`). With `DefaultDependencies=no` and no
#: ordering on the bus, a shutdown stops `dbus.service` in parallel with the
#: controller, so a READY controller stopped by a reboot lost the bus in the
#: middle of its close (EOF, then "emergency narrowing unconfirmed", or a
#: hang to TimeoutStopSec and SIGKILL), leaving the grant and journal for the
#: next boot's recovery. Stop order is the reverse of start order, so
#: `After=` here keeps the bus up until the controller has stopped. The
#: 2026-10-26 VM rehearsal (not hardware evidence) showed the calls failing
#: with "Transport endpoint is not connected" without it and succeeding with
#: it. Ordering only: no `Wants=`/`Requires=`, so a node without the bus is
#: not changed by this line and the controller still fails closed there.
SYSTEM_BUS_UNITS = ("dbus.socket", "dbus.service")


#: The accounts the installer creates. `root` is not among them: it exists.
SYSTEM_ACCOUNTS = (
    "azcommission",
    "azobserve",
    "azgatewaywatch",
    "azedgegateway",
    "azgatewaycapture",
    "azaudit",
    "azwatch",
    "azprobe",
    "azintake",
    "azexplain",
    "azedge",
    "azmioentry",
    "azmioref",
    "azknowledge",
    # The passive NOC observer (U3). Not a specification service account:
    # no daemon classifies it as a service principal, and it is in no
    # socket group.
    "aznoc",
    "azui",
    # The operations service (ADR-0028). In no group but its own; polkit
    # lets it restart a fixed list of units and nothing else.
    "azops",
    # M.I.O. advice (ADR-0030). Never an operator at any daemon.
    "azmioadvice",
    # The Edge-directed decoy (ADR-0029): one account per part. Not the
    # removed design's `azdecoy`, which the residue check still refuses.
    *decoy.DECOY_ACCOUNTS,
)


#: The units that run as root: the activation controller, and the
#: re-commissioning helper (ADR-0031 P1, owner decision 2026-12-12; AGENTS.md
#: names it). Nothing else, and the helper is pinned whole in
#: `ServiceProfile._check_recommission_unit`.
ROOT_UNITS = (ACTIVATION_CONTROLLER_UNIT, RECOMMISSION_UNIT)
#: What the helper's code needs as root and nothing more: reading and placing
#: the protected commissioning and activation files of other accounts
#: (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`, `CAP_CHOWN`), and
#: the trust enrollment's child becoming `azcommission` (`CAP_SETUID`,
#: `CAP_SETGID`).
RECOMMISSION_CAPABILITIES = ("CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH",
                             "CAP_FOWNER", "CAP_SETGID", "CAP_SETUID")


PROFILES: tuple[ServiceProfile, ...] = (
    ServiceProfile(
        unit=ACTIVATION_CONTROLLER_UNIT,
        executable="/usr/libexec/azazel/az-activated",
        account="root",
        description="Azazel-Nexus activation controller",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/IMPLEMENTATION_SPEC.md",
        after=("systemd-tmpfiles-setup.service", "sysinit.target", "basic.target",
               *COMMISSIONING_STORAGE_MOUNTS, *MISSION_STORAGE_MOUNTS,
               TIME_SYNC_TARGET, *SYSTEM_BUS_UNITS),
        address_families=("AF_UNIX", "AF_NETLINK"),
        read_write_paths=(
            "/var/lib/azazel",
            "/var/lib/azazel/generations",
            "/var/lib/azazel/state",
            "/etc/systemd/system",
            "/run/systemd/system.control",
            "/run/azazel-nexus-bootstrap",
        ),
        # Optional: a node upgraded without re-running install.sh lacks the
        # tmpfiles-created directory, and the controller must still narrow.
        # Without it no marker can be written, so nothing granted can start.
        optional_read_write_paths=("/run/azazel-activation",),
        conditions=(
            ("ConditionPathExists", "!/run/azazel-nexus-bootstrap/controller-used"),
        ),
        default_dependencies=False,
        before=("shutdown.target",),
        conflicts=("shutdown.target",),
        # Owner-approved: the root controller runs without CAP_DAC_*, so it
        # could not open the 0700 audit state or traverse the 2710 operator
        # run directories and connect to the 0660 operator-group sockets.
        # Exactly one capability (CAP_DAC_READ_SEARCH, bit 2, mask 0x4) and
        # exactly one supplementary group; Ambient stays empty.
        supplementary_groups=("azazel-operator",),
        capability_bounding_set=("CAP_DAC_READ_SEARCH",),
        # The owner-adopted controller lifetime is long-lived Type=notify:
        # mandatory preflight/admission must precede READY, and READY must
        # precede waits on helper units ordered After this controller. The
        # selected activated entrypoint retains this supervisor through cleanup.
        unit_type="notify",
        extra=(("Restart", "no"), ("KillMode", "control-group"),
               ("NotifyAccess", "main"), ("WatchdogSec", "30s"),
               ("WatchdogSignal", "SIGKILL"),
               # 60 s: the main pass has one 45 s monotonic budget (a wait of
               # up to 5 s for the pass lock included), leaving 15 s for READY
               # and its barrier.
               ("TimeoutStartSec", "60s"), ("TimeoutStopSec", "10s"),
               ("TimeoutStartFailureMode", "kill"),
               ("TimeoutStopFailureMode", "kill"),
               ("KillSignal", "SIGTERM"), ("FinalKillSignal", "SIGKILL"),
               ("SendSIGKILL", "yes"),
               ("SetLoginEnvironment", "no"),
               # systemd >= 254 otherwise bind-mounts the unit's memory.pressure
               # writable below the read-only /sys/fs/cgroup; the cgroup mount
               # admission refuses any mount below it.
               ("MemoryPressureWatch", "off"),
               ("UnsetEnvironment", " ".join(BOOTSTRAP_UNSET_ENVIRONMENT))),
        rationale=(
            "The one daemon that runs as root, and the reason the other three "
            "do not: unmasking a unit means writing under /etc/systemd/system, "
            "and isolating that here is what leaves the rest unprivileged. "
            "Read-only route netlink rechecks full commissioning evidence; "
            "no network-admin capability or internet address family is granted."
        ),
    ),
    ServiceProfile(
        unit="azazel-commissiond.service",
        executable="/usr/libexec/azazel/az-commissiond",
        account="azcommission",
        description="Azazel-Nexus commissioning daemon",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/commissioning.md",
        address_families=("AF_UNIX", "AF_NETLINK"),
        # azknowledge: group read of the Lite trust root it writes (#86).
        # azaudit-submit: auditd's append-only listener, for its accepted
        # Lite revocations (P4); it reaches no operator socket through it.
        supplementary_groups=("azknowledge", "azaudit-submit"),
        read_write_paths=(
            "/var/lib/azazel/run/commission",
            "/var/lib/azazel/state/commission",
            "/var/lib/azazel/lite-trust",
        ),
        after=(ACTIVATION_CONTROLLER_UNIT, "azazel-auditd.service", "sysinit.target", "basic.target"),
        requires=(ACTIVATION_CONTROLLER_UNIT, "azazel-auditd.service"),
        binds_to=(ACTIVATION_CONTROLLER_UNIT, "azazel-auditd.service"),
        default_dependencies=False,
        before=("shutdown.target",),
        conflicts=("shutdown.target",),
        extra=(("Restart", "no"), ("KillMode", "control-group"),
               ("NotifyAccess", "main"),
               ("TimeoutStartSec", "30s"), ("TimeoutStopSec", "10s"),
               ("TimeoutStartFailureMode", "kill"),
               ("TimeoutStopFailureMode", "kill"),
               ("KillSignal", "SIGTERM"), ("FinalKillSignal", "SIGKILL"),
               ("SendSIGKILL", "yes"),
               ("SetLoginEnvironment", "no"),
               ("UnsetEnvironment", " ".join(BOOTSTRAP_UNSET_ENVIRONMENT))),
        rationale=(
            "Reads IFLA_PERM_ADDRESS over a route netlink socket, which needs "
            "neither CAP_NET_ADMIN nor an internet address family. It gets "
            "neither. It is not root. Its notify startup waits for auditd, "
            "and loss of auditd also stops commissioning."
        ),
    ),
    ServiceProfile(
        unit="azazel-auditd.service",
        executable="/usr/libexec/azazel/az-auditd",
        account="azaudit",
        description="Azazel-Nexus audit ledger",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/IMPLEMENTATION_SPEC.md",
        address_families=("AF_UNIX",),
        # Its socket leaves (azaudit:azazel-operator 2710, and the explainer's
        # append-only azaudit:azaudit-submit 2710), its chain and its refusal
        # records. Nothing else under the run tree is its to write, except
        # its operator-readable capacity snapshot (azaudit:azazel-operator
        # 2750, #211), which is optional: auditd is bootstrap-critical and
        # must start on a node where install.sh has not created that leaf.
        read_write_paths=(
            "/var/lib/azazel/run/audit",
            "/var/lib/azazel/run/audit-submit",
            "/var/lib/azazel/state/audit",
            "/var/lib/azazel/state/auditd",
        ),
        optional_read_write_paths=("/var/lib/azazel/run/audit-status",
                                   "/var/lib/azazel/run/ui-read/audit"),
        after=(ACTIVATION_CONTROLLER_UNIT, "sysinit.target", "basic.target"),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        binds_to=(ACTIVATION_CONTROLLER_UNIT,),
        default_dependencies=False,
        before=("shutdown.target",),
        conflicts=("shutdown.target",),
        extra=(("Restart", "no"), ("KillMode", "control-group"),
               ("NotifyAccess", "main"),
               ("TimeoutStartSec", "30s"), ("TimeoutStopSec", "10s"),
               ("TimeoutStartFailureMode", "kill"),
               ("TimeoutStopFailureMode", "kill"),
               ("KillSignal", "SIGTERM"), ("FinalKillSignal", "SIGKILL"),
               ("SendSIGKILL", "yes"),
               ("SetLoginEnvironment", "no"),
               ("UnsetEnvironment", " ".join(BOOTSTRAP_UNSET_ENVIRONMENT))),
        rationale=(
            "Appends to a hash chain on local storage. It needs no capability "
            "and no network, and it is the single writer, so nothing else "
            "needs write access to the chain."
        ),
    ),
    ServiceProfile(
        # The ordinary path's audit writer (ADR 0008, 2026-10-30): the same
        # program, account, chain, sockets and writable leaves as the
        # bootstrap helper above, with the lifetime of a loop unit instead of
        # the controller's. Granted by a pass like the other loop units (its
        # marker), required by and ordered after the controller, and not
        # bound to it: the controller exits right after READY, and a bound
        # writer would stop with it, which is why the bootstrap helper could
        # never serve the integrated loop. The helper itself is unchanged; the
        # bootstrap's loaded-unit policy pins its `BindsTo=`. az-auditd takes
        # a one-writer lock first, so the two can never write the chain at
        # once.
        unit="azazel-auditd-loop.service",
        # Its own wrapper name for the same callable (`az-auditd-loop` in
        # runtime/pyproject.toml), as every governed unit has.
        executable="/usr/libexec/azazel/az-auditd-loop",
        account="azaudit",
        description="Azazel-Nexus audit ledger for the integrated loop",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/adr/0008-lite-trust-operations.md",
        address_families=("AF_UNIX",),
        read_write_paths=(
            "/var/lib/azazel/run/audit",
            "/var/lib/azazel/run/audit-submit",
            "/var/lib/azazel/state/audit",
            "/var/lib/azazel/state/auditd",
        ),
        # The same optional leaves as the helper, the UI copy (#389) among
        # them: the same daemon writes both in either lifetime.
        optional_read_write_paths=("/var/lib/azazel/run/audit-status",
                                   "/var/lib/azazel/run/ui-read/audit"),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-auditd-loop.service"),
        rationale=(
            "Appends to the same hash chain as the bootstrap helper, for the "
            "integrated loop: Knowledge Lite imports, trust maintenance and "
            "incident records. No capability, no network, single writer by "
            "lock. Granted by the pass and not bound to the controller, so it "
            "outlives the controller's exit."
        ),
    ),
    ServiceProfile(
        unit="azazel-watchdog.service",
        executable="/usr/libexec/azazel/az-watchdog",
        account="azwatch",
        description="Azazel-Nexus degradation coordinator",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/capability-model.md",
        address_families=("AF_UNIX",),
        # Its socket leaf (azwatch:azazel-operator 2710) and its fence and
        # refusal records. Masking is brokered over the controller's socket,
        # which is a connect, not a write.
        read_write_paths=(
            "/var/lib/azazel/run/watchdog",
            "/var/lib/azazel/state/watchdog",
        ),
        # After the controller like every other `Requires=` dependent
        # (#251 L-9): its marker condition is then evaluated only after the
        # controller has reset the markers and sent READY. No pass writes
        # this marker, and the supporting-only bootstrap starts only auditd
        # and commissiond, so ordering changes no start.
        after=("azazel-auditd.service", ACTIVATION_CONTROLLER_UNIT),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-watchdog.service"),
        rationale=(
            "Can mask and cannot unmask. Masking a unit it does not own is "
            "brokered by the activation controller's socket, so it needs no "
            "privilege of its own."
        ),
    ),
    ServiceProfile(
        unit=GATEWAY_UNIT,
        executable="/opt/azazel/edge-core/bin/azazel-edge-core --gateway-core",
        account="azedgegateway",
        description="Azazel-Nexus commissioned gateway observation producer",
        documentation="https://github.com/01rabbit/Azazel-Nexus/issues/511",
        address_families=("AF_UNIX",),
        read_write_paths=("/var/lib/azazel/edge-gateway",),
        supplementary_groups=("azedge",),
        after=(ACTIVATION_CONTROLLER_UNIT, GATEWAY_WATCH, GATEWAY_SOURCE),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        binds_to=(GATEWAY_WATCH, GATEWAY_SOURCE),
        conditions=_grant_condition(GATEWAY_UNIT),
        unit_type="notify",
        extra=(
            ("PrivateNetwork", "yes"),
            ("Environment", "AZAZEL_DEFENSE_ENFORCE=false"),
            ("Environment", "AZAZEL_DEFENSE_DRY_RUN=true"),
            ("Environment", "AZAZEL_DEFENSE_ENFORCE_LEVEL=advisory"),
            ("Environment", "AZAZEL_DEFENSE_ALLOW_HIGH_IMPACT_AUTO=false"),
            ("Environment", "AZAZEL_FORWARD_AI=true"),
            ("Environment", "AZAZEL_AI_SOCKET=/var/lib/azazel/run/edge-intake/edge-intake.sock"),
            ("Environment", "AZAZEL_FORWARD_LOG=false"),
            ("Environment", "AZAZEL_REDIRECT_POLICY_PATH=/opt/azazel/edge-core/config/redirect_policy.yaml"),
            ("NotifyAccess", "main"),
            ("Environment", "AZAZEL_DEFENSE_RELEASE_LEDGER=/var/lib/azazel/edge-gateway/release-ledger.json"),
            ("Environment", "AZAZEL_UNDELIVERED_SPOOL=/var/lib/azazel/edge-gateway/undelivered.jsonl"),
            ("Environment", "AZAZEL_NORMALIZED_EVENT_LOG=/var/lib/azazel/edge-gateway/events.jsonl"),
        ),
    ),
    ServiceProfile(
        unit="azazel-edge-core.service",
        executable="/opt/azazel/edge-core/bin/azazel-edge-core",
        account="azedge",
        description="Azazel-Nexus observe-only Edge Core",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/edge-package-verification.md",
        address_families=("AF_UNIX",),
        read_write_paths=("/var/lib/azazel/edge-core",),
        after=(ACTIVATION_CONTROLLER_UNIT, WATCH_UNIT),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        binds_to=(WATCH_UNIT,),
        conditions=_grant_condition("azazel-edge-core.service"),
        unit_type="exec",
        # It only connects to the intake socket, which lives under
        # /var/lib/azazel/run and belongs to the intake.
        runtime_directory="",
        extra=(
            # Optional: Edge Core waits for eve.json, it does not need it to start.
            ("ReadOnlyPaths", "-/var/log/suricata"),
            ("Environment", "AZAZEL_DEFENSE_ENFORCE=false"),
            ("Environment", "AZAZEL_DEFENSE_DRY_RUN=true"),
            ("Environment", "AZAZEL_DEFENSE_ENFORCE_LEVEL=advisory"),
            ("Environment", "AZAZEL_DEFENSE_ALLOW_HIGH_IMPACT_AUTO=false"),
            ("Environment", "AZAZEL_FORWARD_AI=true"),
            ("Environment", "AZAZEL_AI_SOCKET=/var/lib/azazel/run/edge-intake/edge-intake.sock"),
            # Edge's own JSONL copy has no rotation and no ceiling. The intake
            # keeps the bounded record; stdout still reaches the journal.
            ("Environment", "AZAZEL_FORWARD_LOG=false"),
            ("Environment", "AZAZEL_REDIRECT_POLICY_PATH=/opt/azazel/edge-core/config/redirect_policy.yaml"),
            ("Environment", "AZAZEL_DEFENSE_RELEASE_LEDGER=/var/lib/azazel/edge-core/release-ledger.json"),
            ("Environment", "AZAZEL_EVE_PATH=/var/log/suricata/eve.json"),
            # A path socket needs no network stack; IPAddressDeny is a filter,
            # this is none at all.
            ("PrivateNetwork", "yes"),
            ("LogRateLimitIntervalSec", "30"),
            ("LogRateLimitBurst", "200"),
            # Detection comes first when the node is busy: a flood's parsing,
            # explanation or a local model must not delay Edge's own loop.
            # A weight, not a cap; an idle node runs everything as before.
            ("CPUWeight", "400"),
        ),
        rationale=(
            "The verified package path is fixed; no manifest supplies a command. "
            "Observe-only detection needs no capabilities or internet sockets. "
            "Only its private state leaf is writable; Suricata access is read-only."
        ),
    ),
    ServiceProfile(
        unit="azazel-edge-intaked.service",
        executable="/usr/libexec/azazel/az-edge-intaked",
        account="azintake",
        description="Azazel-Nexus receive-only Edge findings intake",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/integration-loop.md",
        address_families=("AF_UNIX",),
        # Reads the decoy's contacts file, no username in it (ADR-0029 D6,
        # Q12); the group is the file's only reader.
        supplementary_groups=(decoy.INTAKE_GROUP,),
        runtime_directory="",
        read_write_paths=("/var/lib/azazel/edge-incidents", "/var/lib/azazel/edge-intake", "/var/lib/azazel/run/edge-intake",
                          "/var/lib/azazel/run/edge-intake-status"),
        optional_read_write_paths=("/var/lib/azazel/run/ui-read/edge-intake",),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-edge-intaked.service"),
        # No Restart=: systemd's default is no, and only the bootstrap pair
        # may declare lifecycle settings (test_runtime_bootstrap_lifetime).
        extra=(("PrivateNetwork", "yes"),
               ("TimeoutStartSec", "30s"), ("MemoryMax", "256M"),
               ("TasksMax", "32"), ("LimitNOFILE", "256"),
               ("LimitFSIZE", "128M")),
        rationale="Receives bounded observations; no Edge control or enforcement authority.",
    ),
    ServiceProfile(
        unit="azazel-incident-explaind.service",
        executable="/usr/libexec/azazel/az-incident-explaind",
        account="azexplain",
        description="Azazel-Nexus local incident explanation",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/integration-loop.md",
        address_families=("AF_UNIX",),
        runtime_directory="",
        read_write_paths=("/var/lib/azazel/incident-explain",
                          "/var/lib/azazel/run/incident-explain-status"),
        # The read-only UI's copies (ADR-0007), optional like every snapshot
        # leaf: a node upgraded without re-running install.sh still starts.
        optional_read_write_paths=("/var/lib/azazel/run/ui-read/incident-explain",
                                   # ADR-0030 Q3: M.I.O. advice's copy of recent.json.
                                   MIO_ADVICE_RECENT),
        # Each group reaches exactly one thing: the incident chains, and the
        # explainer-only listeners of Knowledge, auditd and M.I.O. entry. Not
        # azazel-operator: that would reach every operator socket (#213 O1).
        supplementary_groups=("azincident-read", "azknowledge-read", "azaudit-submit", "azmio-advise"),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-incident-explaind.service"),
        # No Restart=: systemd's default is no, and only the bootstrap pair
        # may declare lifecycle settings (test_runtime_bootstrap_lifetime).
        extra=(("PrivateNetwork", "yes"),
               ("TimeoutStartSec", "30s"), ("MemoryMax", "256M"),
               ("TasksMax", "32"), ("LimitNOFILE", "256"),
               ("LimitFSIZE", "128M")),
        rationale="Receives bounded observations; no Edge control or enforcement authority.",
    ),
    ServiceProfile(
        unit="azazel-edge-probed.service",
        executable="/usr/libexec/azazel/az-edge-probed",
        account="azprobe",
        description="Azazel-Nexus Edge health and running probe",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/edge-package-verification.md",
        address_families=("AF_UNIX",),
        # Only its own result leaf (azprobe:azazel-operator 2750). The result
        # is `edge_package.PROBE_STATE_PATH`, written as a temporary file in
        # that leaf and renamed into place; a rename needs the directory
        # writable, and the leaf is the smallest directory that holds both.
        read_write_paths=("/var/lib/azazel/run/edge-probe",),
        # Sample running state after Edge Core's start job, when one exists.
        # The ordering does not enqueue Edge Core on its own.
        after=(ACTIVATION_CONTROLLER_UNIT, EDGE_UNIT),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-edge-probed.service"),
        unit_type="oneshot",
        rationale=(
            "Runs once and exits. It executes exactly two things -- the Edge "
            "health contract at a fixed path, and a read-only D-Bus property "
            "query -- and it writes one bounded file. It is not root, it "
            "takes no argument that could redirect it, and `AF_UNIX` is all "
            "it needs: "
            "the D-Bus connection it reads unit state over is one. It writes "
            "only into its own result leaf, which the operator group may "
            "read, and the result holds no secret: a "
            "version, a digest, two verdicts and their reasons."
        ),
    ),
    ServiceProfile(
        unit="azazel-mio-entryd.service",
        executable="/usr/libexec/azazel/az-mio-entryd",
        account="azmioentry",
        supplementary_groups=("azazel-operator",),
        # Private read-only snapshot: no commissioning key or permission change.
        # The two proposal files carry raw identity and are read from the
        # encrypted commissioning volume itself, never copied out (#244); only
        # the reviewed signature lives in /etc/azazel/mio-profile. A locked
        # volume leaves the sources missing, and the fallback selects CORE.
        extra=(("LoadCredential", "mio-profile_commissioning-proposal.expected.json:"
                                  "/etc/azazel/commissioning/commissioning-proposal.expected.json"),
               ("LoadCredential", "mio-profile_commissioning-proposal.json:"
                                  "/etc/azazel/commissioning/commissioning-proposal.json"),
               ("LoadCredential", "mio-profile_commissioning-proposal.sig:"
                                  "/etc/azazel/mio-profile/commissioning-proposal.sig"),
               ("LoadCredential", "mio-trust:/etc/azazel/operator-trust/operators.json"),
               ("LoadCredential", "mio-node:/etc/azazel/node.yaml"),
               ("SetCredential", "mio-profile_commissioning-proposal.expected.json:absent"),
               ("SetCredential", "mio-profile_commissioning-proposal.json:absent"),
               ("SetCredential", "mio-profile_commissioning-proposal.sig:absent"),
               ("SetCredential", "mio-trust:absent"),
               ("SetCredential", "mio-node:absent")),
        description="Azazel-Nexus M.I.O. routing entry service",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/mio-runtime.md",
        address_families=("AF_UNIX",),
        read_write_paths=(
            "/var/lib/azazel/state/mio", "/var/lib/azazel/run/mio-entry",
            "/var/lib/azazel/run/mio-advise",
        ),
        # Its operator-readable capability snapshot (U2): the ledger stays
        # 0700, and a missing leaf (install.sh not re-run) does not stop it.
        optional_read_write_paths=("/var/lib/azazel/run/mio-status",
                                   "/var/lib/azazel/run/ui-read/mio"),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-mio-entryd.service"),
        rationale=(
            "Routes and records handoffs over Unix sockets only. "
            "Holds no provider, network family or capability."
        ),
    ),
    ServiceProfile(
        unit="azazel-mio-referenced.service",
        executable="/usr/libexec/azazel/az-mio-referenced",
        account="azmioref",
        description="Azazel-Nexus M.I.O. playbook reference service",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/mio-runtime.md",
        address_families=("AF_UNIX",),
        # Its own ledger leaf and socket leaf. No model store, model
        # admission, operator trust or Knowledge access: a reference is
        # verified playbook prose and nothing a model needs.
        read_write_paths=(
            "/var/lib/azazel/state/mio-reference", "/var/lib/azazel/run/mio-reference",
        ),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-mio-referenced.service"),
        supplementary_groups=("azmission-read",),
        extra=(
            ("ReadOnlyPaths", "-/etc/azazel/mission-pack.json"),
            ("ReadOnlyPaths", "-/data/azazel/mission-packs"),
            ("PrivateNetwork", "yes"),
            ("TimeoutStartSec", "30s"),
            ("MemoryMax", "256M"),
            ("MemorySwapMax", "0"),
            ("TasksMax", "16"),
            ("LimitNOFILE", "256"),
            ("LimitFSIZE", "16777216"),
            ("LogRateLimitIntervalSec", "30"),
            ("LogRateLimitBurst", "50"),
        ),
        rationale=(
            "Serves verified playbook references for the deterministic handoff. "
            "It runs no model, holds no model path, starts no process and has "
            "no network namespace. There is no model host in this build "
            "(ADR-0016)."
        ),
    ),
    ServiceProfile(
        unit="azazel-knowledge-lited.service",
        executable="/usr/libexec/azazel/az-knowledge-lited",
        account="azknowledge",
        description="Azazel-Nexus Knowledge Lite read service",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/knowledge-lite-consumer.md",
        address_families=("AF_UNIX",),
        # auditd's append-only listener only, for its ROOT-requested imports
        # (P4). Never azazel-operator: it reaches no other daemon socket.
        supplementary_groups=("azaudit-submit",),
        read_write_paths=(
            "/var/lib/azazel/knowledge", "/var/lib/azazel/run/knowledge",
            "/var/lib/azazel/run/knowledge-read",
            "/var/lib/azazel/state/knowledge",
        ),
        # Its operator-readable status snapshot (U2), optional so that a
        # node upgraded without re-running install.sh still starts it.
        optional_read_write_paths=("/var/lib/azazel/run/knowledge-status",
                                   "/var/lib/azazel/run/ui-read/knowledge"),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-knowledge-lited.service"),
        extra=(("ReadOnlyPaths", "/var/lib/azazel/lite-trust"),),
        rationale=(
            "Serves Lite status and lookup with read-only public trust, and "
            "the ROOT-only import of one inbox entry into the store it owns, "
            "recorded through auditd's append-only listener. Trust promotion "
            "and revocations remain with commissiond."
        ),
    ),
    ServiceProfile(
        unit=MIO_ADVICE_UNIT,
        executable="/usr/libexec/azazel/az-mio-advised",
        account=MIO_ADVICE_ACCOUNT,
        description="Azazel-Nexus M.I.O. advice (advice only; Edge decides)",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/mio-advice.md",
        address_families=("AF_UNIX", "AF_INET"),
        supplementary_groups=(MIO_ADVICE_RECENT_GROUP, "azknowledge-read"),
        read_write_paths=(MIO_ADVICE_STATE,),
        # Its operator-readable status leaf and the UI's copy (ADR-0030 D9),
        # optional like every snapshot leaf: a node upgraded without
        # re-running install.sh still starts.
        optional_read_write_paths=(MIO_ADVICE_STATUS, MIO_ADVICE_UI),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition(MIO_ADVICE_UNIT),
        unit_type="exec",
        extra=(
            ("TimeoutStartSec", "30s"),
            ("MemoryMax", "256M"),
            ("MemorySwapMax", "0"),
            ("TasksMax", "16"),
            ("LimitNOFILE", "256"),
            ("LimitFSIZE", "134217728"),
            ("LogRateLimitIntervalSec", "30"),
            ("LogRateLimitBurst", "50"),
            # Detection and explanation come first when the node is busy.
            ("CPUWeight", "50"),
        ),
        rationale=(
            "Asks the shared MIO core for advice on Edge incidents the explainer "
            "validated, with verified Knowledge Lite rows; MIO writes every prompt. "
            "AF_INET reaches only the model host on 127.0.0.1, and only a model "
            "the root-owned pin file names with its digest. "
            "Advice only: no Edge, intake, explainer or enforcement path, no capability"
        ),
    ),
    # The Edge-directed decoy (ADR-0029). Governed, off by default (D8):
    # each starts only when the signed lease names it, on a gateway node.
    ServiceProfile(
        unit=decoy.SHAPE_UNIT,
        executable="/usr/libexec/azazel/az-decoy-shape",
        account=decoy.SHAPE_ACCOUNT,
        description="Azazel-Nexus decoy reply mark and delay (Edge-directed decoy)",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/deception.md",
        address_families=("AF_UNIX", "AF_NETLINK"),
        read_write_paths=(),
        runtime_directory="azazel-decoy-shape",
        runtime_directory_mode="0755",
        capability_bounding_set=("CAP_NET_ADMIN",),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition(decoy.SHAPE_UNIT),
        unit_type="notify",
        extra=(("TimeoutStartSec", "30s"), ("TimeoutStopSec", "30s"),
               ("MemoryMax", "64M"), ("TasksMax", "8"), ("LimitNOFILE", "64")),
        rationale=(
            "Holds the decoy's nft table and the delay of the decoy's replies on "
            "the WAN egress while it runs, and removes both when it stops. "
            "CAP_NET_ADMIN only, never root (ADR-0029 D4). It marks only replies "
            "from a decoy port on flows that were NATed there, so a flow Edge did "
            "not redirect is never slowed (D5). It decides nothing about any "
            "source and creates no interface, namespace or Edge table"
        ),
    ),
    ServiceProfile(
        unit=decoy.DECOY_UNIT,
        executable="/usr/libexec/azazel/az-decoy",
        account=decoy.DECOY_ACCOUNT,
        description="Azazel-Nexus decoy (answers flows Edge redirected; records only)",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/deception.md",
        address_families=("AF_UNIX",),
        read_write_paths=(decoy.RECORDS_DIRECTORY, decoy.STATE_DIRECTORY),
        # The UI's counts-only copy and the intake's contacts file, neither
        # with a username (ADR-0029 D6, owner decisions 2026-12-13).
        optional_read_write_paths=(decoy.UI_COPY_DIRECTORY, decoy.INTAKE_DIRECTORY),
        after=(ACTIVATION_CONTROLLER_UNIT, decoy.SHAPE_UNIT, *decoy.DECOY_SOCKETS),
        requires=(ACTIVATION_CONTROLLER_UNIT, decoy.SHAPE_UNIT, *decoy.DECOY_SOCKETS),
        conditions=_grant_condition(decoy.DECOY_UNIT),
        unit_type="simple",
        extra=(("Sockets", " ".join(decoy.DECOY_SOCKETS)),
               ("PrivateNetwork", "yes"),
               ("ProtectProc", "invisible"),
               ("MemoryMax", "96M"), ("TasksMax", "16"), ("LimitNOFILE", "128"),
               ("LimitFSIZE", "16M")),
        rationale=(
            "Answers only the two listeners systemd passes it and can open no "
            "socket of its own: no capability, AF_UNIX only and "
            "PrivateNetwork=yes (ADR-0029 D3). It runs no command and relays "
            "nothing. Its SSH completes a real handshake with its own host key "
            "and refuses every password. It records the time, port, username "
            "and password length of each contact, never a password or a "
            "source address, and removes its records after 30 days. The "
            "UI's copy it writes holds counts only, and the intake's file "
            "holds no username"
        ),
    ),
    ServiceProfile(
        unit=decoy.SURICATA_UNIT,
        executable="/usr/libexec/azazel/az-wan-suricata",
        account=decoy.SURICATA_ACCOUNT,
        description="Azazel-Nexus WAN Suricata for the Edge-directed decoy",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/deception.md",
        address_families=("AF_UNIX", "AF_NETLINK", "AF_PACKET"),
        read_write_paths=(decoy.SURICATA_STATE,),
        runtime_directory="azazel-wan-suricata",
        capability_bounding_set=("CAP_NET_RAW", "CAP_NET_ADMIN"),
        after=(ACTIVATION_CONTROLLER_UNIT, decoy.SHAPE_UNIT),
        requires=(ACTIVATION_CONTROLLER_UNIT, decoy.SHAPE_UNIT),
        conditions=_grant_condition(decoy.SURICATA_UNIT),
        unit_type="simple",
        extra=(("MemoryMax", "768M"), ("TasksMax", "64"), ("LimitNOFILE", "4096"),
               ("LimitFSIZE", "128M")),
        rationale=(
            "Reads every packet on the WAN through an AF_PACKET ring and writes "
            "alerts for the decoy loop's three rules, which Edge reads. "
            "CAP_NET_RAW and CAP_NET_ADMIN, never root (ADR-0029 D4); no internet "
            "address family. It redirects, blocks and asks for nothing"
        ),
    ),
    ServiceProfile(
        unit=decoy.EVIDENCE_UNIT,
        executable="/usr/libexec/azazel/az-decoy-evidence",
        account=decoy.EVIDENCE_ACCOUNT,
        description="Azazel-Nexus decoy separation evidence for Edge",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/deception.md",
        address_families=("AF_UNIX",),
        read_write_paths=(),
        runtime_directory="azazel-decoy-evidence",
        runtime_directory_mode="0755",
        after=(ACTIVATION_CONTROLLER_UNIT, decoy.SHAPE_UNIT),
        requires=(ACTIVATION_CONTROLLER_UNIT, decoy.SHAPE_UNIT),
        conditions=_grant_condition(decoy.EVIDENCE_UNIT),
        unit_type="simple",
        extra=(("PrivateNetwork", "yes"),
               ("MemoryMax", "48M"), ("TasksMax", "4"), ("LimitNOFILE", "64")),
        rationale=(
            "Every minute, writes the separation evidence Edge requires before it "
            "redirects, only after it has seen the decoy's processes in a network "
            "namespace with loopback alone and the decoy ports listening on the "
            "host, and withdraws it otherwise. It reads world-readable procfs "
            "only: no capability, no group, AF_UNIX only and PrivateNetwork=yes"
        ),
    ),
)


#: The Edge probe's boot preflight (#206 P5, design E1).
EDGE_PROBE_PREFLIGHT_UNIT = "azazel-edge-probe-preflight.service"


def _edge_probe_preflight() -> ServiceProfile:
    """`azazel-edge-probed.service`'s profile, ordered before the controller.

    Derived from the governed probe's declaration rather than restated, so the
    account, executable, address families, writable leaf and shared sandbox
    cannot drift apart: a change to one is a change to both. Only what makes
    it a boot preflight differs -- no `After=`/`Requires=` on the controller,
    `Before=` it instead, a start deadline so a hung probe cannot hold the
    boot, and no `RuntimeDirectory=` (it owns nothing under `/run`; no unit
    declares the bare `/run/azazel` any more, #206 P6).
    """

    probed = next(item for item in PROFILES if item.unit == "azazel-edge-probed.service")
    return replace(
        probed,
        unit=EDGE_PROBE_PREFLIGHT_UNIT,
        description="Azazel-Nexus Edge probe boot preflight",
        after=(),
        requires=(),
        before=(ACTIVATION_CONTROLLER_UNIT,),
        runtime_directory="",
        # Ungoverned and run before the pass: no grant marker can exist yet.
        conditions=(),
        extra=(("TimeoutStartSec", "60s"),),
        rationale=(
            "Not governed by the activation controller: it runs before it, at "
            "every boot, so that the pass reads Edge health from this boot "
            "(probe contract v2 binds the result to the boot id). It runs the "
            "same fixed az-edge-probed as the same unprivileged azprobe "
            "account, in the same sandbox as azazel-edge-probed.service, and "
            "writes only the same result leaf. It opens no network socket: "
            "`AF_UNIX` is all it is allowed, and `IPAddressDeny=any` holds. "
            "It grants nothing; a result it writes only narrows what the pass "
            "may grant, and its failure leaves Edge withheld"
        ),
    )


#: Units installed and enabled beside the controller that the controller
#: does **not** govern: never in `activation.CORE_UNITS`, never masked or
#: unmasked by a pass, and not admitted by any lease. Each is read-only with
#: respect to activation -- it can only narrow what a pass grants.
def _observation_watch() -> ServiceProfile:
    return ServiceProfile(
        unit=WATCH_UNIT,
        executable="/usr/libexec/azazel/az-observation-watch",
        account="azobserve",
        description="Azazel-Nexus commissioned observation lifetime",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/adr/0017-live-observation-withdrawal.md",
        address_families=("AF_UNIX", "AF_NETLINK"),
        read_write_paths=("/run/azazel-observation",),
        conditions=(("ConditionPathExists", grant_marker_path(EDGE_UNIT)),),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        wanted_by=(),
        unit_type="notify",
        extra=(
            ("LoadCredential", f"observation-ticket:/{TICKET_PATH}"),
            ("NotifyAccess", "main"),
            # Includes installed entrypoint and Python import checks during
            # the other loop services' startup. Edge waits for this unit's READY.
            ("TimeoutStartSec", "30s"),
            ("WatchdogSec", "3s"),
        ),
        rationale="A read-only link watcher can withdraw only the Edge Core unit bound to its lifetime.",
    )


UNGOVERNED_PROFILES: tuple[ServiceProfile, ...] = (
    _edge_probe_preflight(),
    _observation_watch(),
    ServiceProfile(
        unit=GATEWAY_WATCH,
        executable="/usr/libexec/azazel/az-gateway-observation-watch",
        account="azgatewaywatch",
        description="Azazel-Nexus commissioned gateway path lifetime",
        documentation="https://github.com/01rabbit/Azazel-Nexus/issues/511",
        address_families=("AF_UNIX", "AF_NETLINK"),
        read_write_paths=("/run/azazel-gateway-observation",),
        conditions=_grant_condition(GATEWAY_UNIT),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        wanted_by=(),
        extra=(
            ("LoadCredential", "observation-ticket:/run/azazel-activation/gateway-observation-ticket"),
            ("NotifyAccess", "main"), ("TimeoutStartSec", "30s"), ("WatchdogSec", "3s"),
        ),
    ),
    ServiceProfile(
        unit=GATEWAY_SOURCE,
        executable="/opt/azazel/edge-core/bin/azazel-edge-core --gateway-source",
        account="azgatewaycapture",
        description="Azazel Edge capture on the commissioned protected bridge",
        documentation="https://github.com/01rabbit/Azazel-Nexus/issues/511",
        address_families=("AF_UNIX", "AF_NETLINK", "AF_PACKET"),
        capability_bounding_set=("CAP_NET_RAW",),
        read_write_paths=("/run/azazel-gateway-source-proof",),
        runtime_directory="azazel-edge-gateway-source",
        conditions=_grant_condition(GATEWAY_UNIT),
        after=(ACTIVATION_CONTROLLER_UNIT, GATEWAY_WATCH),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        binds_to=(GATEWAY_WATCH,),
        wanted_by=(),
        extra=(("NotifyAccess", "main"), ("TimeoutStartSec", "25s"),
               ("RuntimeDirectoryPreserve", "yes"), ("LimitFSIZE", "64M")),
    ),
)


#: The operator observers (U2): each runs once per period of its timer and
#: writes one operator-readable snapshot. Ungoverned and not enabled by the
#: installer (an operator enables the timer), required by nothing.
OBSERVER_PROFILES: tuple[ServiceProfile, ...] = (
    ServiceProfile(
        unit=UNITS_OBSERVE_UNIT,
        executable="/usr/libexec/azazel/az-units-observe",
        account="azprobe",
        description="Azazel-Nexus unit state observer",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/operations.md",
        address_families=("AF_UNIX",),
        read_write_paths=(),
        optional_read_write_paths=("/var/lib/azazel/run/units-status",
                                   "/var/lib/azazel/run/ui-read/units"),
        unit_type="oneshot",
        extra=(("TimeoutStartSec", "30s"),),
        wanted_by=(),
        rationale=(
            "Runs once per period of azazel-units-observe.timer. It reads "
            "LoadState, ActiveState and SubState of the packaged services, a "
            "fixed list, over the system bus through a reader that passes "
            "GetUnit and Properties.Get and refuses every other call, reads "
            "which grant markers under /run/azazel-activation/granted exist "
            "(world-readable, written by the activation pass; ADR-0025) and "
            "the pass summary beside them (/run/azazel-activation/last-pass, "
            "world-readable, written by the same pass; ADR-0027), and "
            "writes one snapshot into its own leaf, which the operator group "
            "may read. It runs as azprobe, the account that already reads the "
            "Edge unit's state for the probe, so no account gains a "
            "permission. `AF_UNIX` is all it needs and `IPAddressDeny=any` "
            "holds. It is not governed, has no [Install] section, and no unit "
            "requires or binds to it"
        ),
    ),
    ServiceProfile(
        unit=NOC_OBSERVE_UNIT,
        executable="/usr/libexec/azazel/az-noc-observe",
        account="aznoc",
        description="Azazel-Nexus passive NOC observer",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/noc-observation.md",
        # Netlink for the one NETLINK_ROUTE dump; no internet family, and
        # no PrivateNetwork, because the host's links are what it reads.
        address_families=("AF_NETLINK", "AF_UNIX"),
        read_write_paths=(),
        optional_read_write_paths=("/var/lib/azazel/run/noc-status",
                                   "/var/lib/azazel/run/ui-read/noc"),
        unit_type="oneshot",
        extra=(("TimeoutStartSec", "60s"),),
        wanted_by=(),
        rationale=(
            "Runs once per period of azazel-noc-observe.timer. It makes the "
            "passive observation az-nexus-noc prints: one NETLINK_ROUTE dump "
            "of links, addresses and routes, sysfs counters read twice, the "
            "resolver files and DHCP lease files. It sends no packet, probes "
            "nothing and resolves no name, and `IPAddressDeny=any` holds. It "
            "writes counts and codes keyed by ifindex into its own leaf, "
            "which the operator group may read: no interface name, MAC or "
            "address. It runs as its own unprivileged account aznoc, which is "
            "in no socket group. It is not governed, has no [Install] "
            "section, and no unit requires or binds to it"
        ),
    ),
)

#: The read-only operator UI (U5). Not governed: no grant marker, never masked
#: or unmasked by a pass, in no lease, and no other unit requires it, so
#: stopping it stops nothing else. `disable` in the preset: an operator who
#: wants it enables `azazel-ui.socket`.
UI_PROFILES: tuple[ServiceProfile, ...] = (
    ServiceProfile(
        unit=UI_UNIT,
        executable="/usr/libexec/azazel/az-ui",
        account="azui",
        description="Azazel-Nexus read-only operator UI",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/operator-ui.md",
        address_families=("AF_UNIX",),
        read_write_paths=(UI_LOGIN_DIRECTORY,),
        after=(UI_SOCKET,),
        requires=(UI_SOCKET,),
        unit_type="simple",
        extra=(
            ("PrivateNetwork", "yes"),
            ("ProtectProc", "invisible"),
            ("RemoveIPC", "yes"),
            ("Restart", "on-failure"),
            ("RestartSec", "5s"),
            ("TimeoutStopSec", "10s"),
            ("MemoryMax", "192M"),
            ("MemorySwapMax", "0"),
            ("TasksMax", "32"),
            ("LimitNOFILE", "128"),
            ("LimitFSIZE", "65536"),
            ("LogRateLimitIntervalSec", "30"),
            ("LogRateLimitBurst", "50"),
        ),
        wanted_by=(),
        rationale=(
            "Operator UI. It shows what azazel-nexus status --json "
            "and setup --json show and performs no operation itself: an "
            "operation the operator presses is passed to az-opsd over the "
            "socket azazel-opsd.socket creates for the azui group (ADR-0028). "
            "It accepts on the loopback socket "
            "azazel-ui.socket passes and never creates a socket of an internet "
            "family: AF_UNIX only and PrivateNetwork=yes. It runs as azui with "
            "no supplementary group, so it reaches no other daemon socket. It reads "
            "the snapshot copies each writer puts in its run/ui-read leaf, "
            "whose group is azui (ADR-0007), and otherwise only what any "
            "account may; a source it cannot read is shown as permission "
            "denied. It writes only the login-code leaf, which the operator "
            "group reads. Not governed and required by no unit: stopping it "
            "stops nothing else"
        ),
    ),
)


#: The operations service (ADR-0028). Not governed: no grant marker, never
#: masked or unmasked by a pass, in no lease, required by no unit. `disable`
#: in the preset: an operator who wants the console's operations enables
#: `azazel-opsd.socket`, which starts the service on the UI's first request.
OPS_PROFILES: tuple[ServiceProfile, ...] = (
    ServiceProfile(
        unit=OPS_UNIT,
        executable="/usr/libexec/azazel/az-opsd",
        account="azops",
        description="Azazel-Nexus operator console operations",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/adr/0028-operator-console-operations.md",
        address_families=("AF_UNIX", "AF_NETLINK"),
        capability_bounding_set=("CAP_NET_ADMIN",),
        read_write_paths=(OPS_STATE_DIRECTORY,),
        # The operator's M.I.O. settings (ADR-0028 D6 c), optional like a
        # snapshot leaf: a node upgraded without re-running install.sh still
        # starts, and saving the settings is refused there.
        optional_read_write_paths=(OPS_MIO_SETTINGS,),
        after=(OPS_SOCKET,),
        requires=(OPS_SOCKET,),
        unit_type="simple",
        extra=(
            ("ProtectProc", "invisible"),
            ("RemoveIPC", "yes"),
            ("Restart", "on-failure"),
            ("RestartSec", "5s"),
            ("TimeoutStopSec", "10s"),
            ("MemoryMax", "128M"),
            ("MemorySwapMax", "0"),
            ("TasksMax", "16"),
            ("LimitNOFILE", "64"),
            ("LimitFSIZE", "16777216"),
            ("LogRateLimitIntervalSec", "30"),
            ("LogRateLimitBurst", "50"),
        ),
        wanted_by=(),
        rationale=(
            "Performs what an operator presses in the console, one verb from a "
            "fixed table with validated arguments, and runs no shell and no "
            "free-form command (ADR-0028). It accepts only on the Unix socket "
            "azazel-opsd.socket passes, which only the azui group can open, and "
            "refuses every peer uid but azui's. It runs as azops: not root, no "
            "supplementary group. Its one capability, CAP_NET_ADMIN, with "
            "AF_UNIX AF_NETLINK and the host's network namespace, is for the "
            "network roles an operator assigns: ip link bridge ports and the "
            "gateway's own two nftables tables, undone automatically unless "
            "confirmed, and the bandwidth limits an operator set, as tc qdiscs on "
            "br0 only, never on the upstream; no internet family. It restarts a unit only from a fixed list, "
            "through systemd's D-Bus, where a polkit rule allows azops exactly "
            "those restarts. It records every operation in a hash chain before "
            "and after it acts and refuses when it cannot. It writes only its "
            "state leaf and the operator's settings for the advice model, which "
            "only narrow the root-owned model pins. Not governed and required by no unit: stopping it "
            "stops nothing else"
        ),
    ),
)


def render_observer_timer(timer: str, service: str, period: str, description: str) -> str:
    """An observer's timer, byte for byte (U2).

    Runs `service` one `period` after boot and then every `period` after it
    last started. `AccuracySec=1s` keeps the period from stretching to
    systemd's default minute. `WantedBy=timers.target`, so an operator
    enables the timer and never the service. No `Persistent=`, no
    `WakeSystem=`, and nothing in it requires or binds to anything.
    """

    return "\n".join((
        *_GENERATED_HEADER,
        f"# Runs {service} every {period}. It reads and writes one snapshot only;",
        "# no unit requires or binds to it, so stopping it stops nothing else.",
        "# Not governed by the activation controller and not enabled by the installer.",
        "",
        "[Unit]",
        f"Description={description}",
        "Documentation=https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/operations.md",
        "",
        "[Timer]",
        f"OnBootSec={period}",
        f"OnUnitActiveSec={period}",
        "AccuracySec=1s",
        f"Unit={service}",
        "",
        "[Install]",
        "WantedBy=timers.target",
        "",
    ))


#: Every packaged service, governed or not, for the renderer and the installer.
#: The re-commissioning helper (ADR-0031 P1). Not governed: no grant marker,
#: never masked, in no lease, no `[Install]`; started only by `az-opsd`
#: through systemd, as polkit allows for the fixed instances.
RECOMMISSION_PROFILES: tuple[ServiceProfile, ...] = (
    ServiceProfile(
        unit=RECOMMISSION_UNIT,
        executable=f"{RECOMMISSION_EXECUTABLE} %i",
        account="root",
        description="Azazel-Nexus console re-commissioning step %i",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/adr/0031-console-recommissioning-signing.md",
        address_families=("AF_UNIX", "AF_NETLINK"),
        capability_bounding_set=RECOMMISSION_CAPABILITIES,
        read_write_paths=("/etc/azazel", "/var/lib/azazel", RECOMMISSION_OUTPUT),
        unit_type="oneshot",
        extra=(
            ("ProtectProc", "invisible"),
            ("RemoveIPC", "yes"),
            ("TimeoutStartSec", "15min"),
            ("MemoryMax", "512M"),
            ("MemorySwapMax", "0"),
            ("TasksMax", "32"),
            ("LimitNOFILE", "256"),
            ("SetLoginEnvironment", "no"),
            ("UnsetEnvironment", " ".join(BOOTSTRAP_UNSET_ENVIRONMENT)),
        ),
        wanted_by=(),
        rationale=(
            "Console re-commissioning, one step per instance (ADR-0031, accepted "
            "2026-12-12). The second root unit the owner allowed: a fixed program "
            "whose one argument is the instance name, checked against a fixed list "
            "of steps. No shell and no other program. az-opsd starts an instance "
            "through systemd, which polkit allows azops for exactly those names. "
            "It reads the request az-opsd wrote, runs that step with the product's "
            "own commissioning, activation and trust code, and writes one result. "
            "It never holds a signing key: every signature comes from the operator's "
            "workstation. Not governed and wanted by nothing: it never starts at boot"
        ),
    ),
)

ALL_PROFILES: tuple[ServiceProfile, ...] = (
    PROFILES + UNGOVERNED_PROFILES + OBSERVER_PROFILES
    + UI_PROFILES + OPS_PROFILES + RECOMMISSION_PROFILES)

_GENERATED_HEADER = (
    "# Generated from azazel_nexus_runtime.hardening. Do not edit by hand:",
    "# tests/unit/test_runtime_hardening.py compares this file against what",
    "# the declaration renders, and a hand edit is a difference.",
    "#",
)

#: The observers' timers (U2), with their rendering.
OBSERVER_UNIT_FILES: tuple[tuple[str, str], ...] = (
    (UNITS_OBSERVE_TIMER, render_observer_timer(
        UNITS_OBSERVE_TIMER, UNITS_OBSERVE_UNIT, "30s",
        "Azazel-Nexus unit state observer period")),
    (NOC_OBSERVE_TIMER, render_observer_timer(
        NOC_OBSERVE_TIMER, NOC_OBSERVE_UNIT, "60s",
        "Azazel-Nexus passive NOC observer period")),
)
def render_ui_socket() -> str:
    """`azazel-ui.socket`, byte for byte (U5).

    systemd, not the UI, listens: on `UI_LISTEN_STREAM` (IPv4 loopback) and
    nothing else, and hands the listening socket to `UI_UNIT` (fd 3), which
    only accepts on it. `IPAddressDeny=any` with `IPAddressAllow=localhost`
    applies to the listening socket and the connections it accepts (a
    socket-activated service's own lists cover only sockets it creates).
    `WantedBy=sockets.target`; the preset says `disable`, so only an
    operator's `systemctl enable` makes it listen at boot.
    """

    return "\n".join((
        *_GENERATED_HEADER,
        "# The read-only operator UI's listener (docs/operator-ui.md). systemd listens on",
        "# IPv4 loopback only and passes the socket to azazel-ui.service, which accepts",
        "# on it and never creates a network socket. Not enabled by the installer.",
        "",
        "[Unit]",
        "Description=Azazel-Nexus read-only operator UI (loopback listener)",
        "Documentation=https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/operator-ui.md",
        "",
        "[Socket]",
        f"ListenStream={UI_LISTEN_STREAM}",
        "Accept=no",
        "FreeBind=no",
        "Backlog=16",
        "MaxConnections=16",
        "IPAddressDeny=any",
        "IPAddressAllow=localhost",
        f"Service={UI_UNIT}",
        "",
        "[Install]",
        "WantedBy=sockets.target",
        "",
    ))


#: The UI's socket unit, with its rendering.
UI_UNIT_FILES: tuple[tuple[str, str], ...] = ((UI_SOCKET, render_ui_socket()),)


def render_ops_socket() -> str:
    """`azazel-opsd.socket`, byte for byte (ADR-0028 D2).

    systemd, not the service, creates the socket: a path in a `root:azui
    0710` directory, owned `azops:azui`, mode `0660`. Only a process whose
    group is `azui` (the UI's own, which no other account joins) can open
    it; `az-opsd` also refuses every peer uid but `azui`'s. `Accept=no`: the
    service gets the listener (fd 3) and handles one request at a time.
    `WantedBy=sockets.target`; the preset says `disable`, so only an
    operator's `systemctl enable` makes it listen at boot.

    `Wants=` the service (owner decision 2026-12-12 on ADR-0028 D6 d): once
    the socket is enabled, `az-opsd` starts at boot, not at the console's
    first request, so the bandwidth limits an operator saved are on the LAN
    without anyone opening the console. The service is still the same
    unprivileged `azops` process with the listener systemd passes; this adds
    no unit, account or capability, and does not involve the activation
    controller or its pass.
    """

    return "\n".join((
        *_GENERATED_HEADER,
        "# The operator console's operations socket (ADR-0028). Only the azui group",
        "# can open it, and az-opsd answers only az-ui's account. Not enabled by",
        "# the installer.",
        "",
        "[Unit]",
        "Description=Azazel-Nexus operator console operations (local socket)",
        "Documentation=https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/adr/0028-operator-console-operations.md",
        "# Starts az-opsd at boot so that the saved bandwidth limits apply without a request.",
        f"Wants={OPS_UNIT}",
        "",
        "[Socket]",
        f"ListenStream={OPS_LISTEN_STREAM}",
        "Accept=no",
        "SocketUser=azops",
        "SocketGroup=azui",
        "SocketMode=0660",
        "DirectoryMode=0710",
        "RemoveOnStop=yes",
        "Backlog=8",
        "MaxConnections=8",
        f"Service={OPS_UNIT}",
        "",
        "[Install]",
        "WantedBy=sockets.target",
        "",
    ))


#: The operations service's socket unit, with its rendering.
OPS_UNIT_FILES: tuple[tuple[str, str], ...] = ((OPS_SOCKET, render_ops_socket()),)


def render_decoy_socket(socket_unit: str) -> str:
    """One of the decoy's two listeners, byte for byte (ADR-0029 D3).

    systemd, not the decoy, listens: on the redirect target, in the host's
    network namespace, and passes the listener (named `ssh` or `http`) to
    `azazel-decoy.service`, which only accepts on it. The decoy's table
    drops any connection to these ports that was not NATed there, so only a
    flow Edge redirected reaches them. No `[Install]` section: only the
    granted decoy pulls a socket in (`Requires=`), and the socket carries
    the decoy's grant condition too.

    The socket is ordered after the activation controller, so its condition
    is evaluated only once this boot's pass has written (or withheld) the
    marker. Without that order the boot transaction started the sockets that
    the decoy's `Requires=` pulled in at once, before the pass: the
    condition failed, the sockets were skipped (which does not fail
    `Requires=`) and the decoy started later without its listeners
    (observed on the pilot, 2026-12-12). `DefaultDependencies=no` because
    the default `Before=sockets.target` would close a cycle through the
    controller's `After=basic.target`; the controller is itself after
    `sysinit.target`, and the shutdown pair is kept explicitly.
    """

    port, name = {decoy.SSH_SOCKET: (decoy.SSH_PORT, "ssh"),
                  decoy.HTTP_SOCKET: (decoy.HTTP_PORT, "http")}[socket_unit]
    return "\n".join((
        *_GENERATED_HEADER,
        f"# Where Edge's redirect lands ({name}). systemd listens and passes the socket to",
        f"# {decoy.DECOY_UNIT}, which has no network of its own. Started only by",
        "# the granted decoy; not enabled by the installer.",
        "",
        "[Unit]",
        f"Description=Azazel-Nexus decoy listener ({name}, port {port})",
        "Documentation=https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/deception.md",
        "DefaultDependencies=no",
        f"After={ACTIVATION_CONTROLLER_UNIT}",
        f"ConditionPathExists={grant_marker_path(decoy.DECOY_UNIT)}",
        "Before=shutdown.target",
        "Conflicts=shutdown.target",
        "",
        "[Socket]",
        f"ListenStream={port}",
        "Accept=no",
        "FreeBind=no",
        "Backlog=32",
        f"FileDescriptorName={name}",
        f"Service={decoy.DECOY_UNIT}",
        "",
    ))


#: The decoy's socket units, with their rendering.
DECOY_UNIT_FILES: tuple[tuple[str, str], ...] = tuple(
    (unit, render_decoy_socket(unit)) for unit in decoy.DECOY_SOCKETS)


def packaged_unit_files() -> tuple[tuple[str, str], ...]:
    """`(name, text)` of every file in `packaging/systemd/`, in order."""

    return tuple((profile.unit, render_unit(profile)) for profile in ALL_PROFILES) + (
        OBSERVER_UNIT_FILES + UI_UNIT_FILES + OPS_UNIT_FILES + DECOY_UNIT_FILES)


def render_unit(profile: ServiceProfile) -> str:
    """The unit file for one profile, byte for byte.

    Deterministic: every sequence is ordered by the declaration rather than by
    a set, so two runs produce the same file and the committed one can be
    compared against it.
    """

    lines = [
        "# Generated from azazel_nexus_runtime.hardening. Do not edit by hand:",
        "# tests/unit/test_runtime_hardening.py compares this file against what",
        "# the declaration renders, and a hand edit is a difference.",
        "#",
    ]
    for line in profile.rationale.split(". "):
        if line.strip():
            lines.append("# " + line.strip().rstrip(".") + ".")
    lines += [
        "",
        "[Unit]",
        f"Description={profile.description}",
        f"Documentation={profile.documentation}",
    ]
    if not profile.default_dependencies:
        lines.append("DefaultDependencies=no")
    for unit in profile.after:
        lines.append(f"After={unit}")
    for key, value in profile.conditions:
        lines.append(f"{key}={value}")
    for unit in profile.before:
        lines.append(f"Before={unit}")
    for unit in profile.conflicts:
        lines.append(f"Conflicts={unit}")
    for unit in profile.requires:
        lines.append(f"Requires={unit}")
    for unit in profile.binds_to:
        lines.append(f"BindsTo={unit}")
    lines += [
        "",
        "[Service]",
        f"Type={profile.unit_type}",
        f"User={profile.account}",
    ]
    if profile.unit == GATEWAY_SOURCE:
        lines.append("Group=azedgegateway")
    if profile.supplementary_groups:
        lines.append(
            "SupplementaryGroups=" + " ".join(profile.supplementary_groups)
        )
    lines += [
        f"ExecStart={profile.executable}",
    ]
    if profile.runtime_directory:
        lines += [
            f"RuntimeDirectory={profile.runtime_directory}",
            f"RuntimeDirectoryMode={profile.runtime_directory_mode}",
        ]
    for key, value in profile.extra:
        lines.append(f"{key}={value}")
    lines.append(
        "RestrictAddressFamilies=" + " ".join(profile.address_families)
    )
    for path in profile.read_write_paths:
        lines.append(f"ReadWritePaths={path}")
    for path in profile.optional_read_write_paths:
        lines.append(f"ReadWritePaths=-{path}")
    for key, value in SHARED_HARDENING:
        if key == "AmbientCapabilities" and profile.unit == GATEWAY_SOURCE:
            value = "CAP_NET_RAW"
        if key == "AmbientCapabilities" and profile.unit in (decoy.SHAPE_UNIT,
                                                            decoy.SURICATA_UNIT):
            # Not root (D4): a non-root process holds a capability only
            # through the ambient set, which the pin keeps equal to the
            # bounding set.
            value = " ".join(profile.capability_bounding_set)
        if key == "AmbientCapabilities" and profile.unit == OPS_UNIT:
            # A non-root account keeps a capability across exec only as an
            # ambient one: `ip` and `nft` inherit it from az-opsd.
            value = "CAP_NET_ADMIN"
        if key == "CapabilityBoundingSet" and profile.capability_bounding_set:
            value = " ".join(profile.capability_bounding_set)
        lines.append(f"{key}={value}")
        if key == "IPAddressDeny" and profile.unit == MIO_ADVICE_UNIT:
            # The one allowance (ADR-0030 D6): the model host on loopback.
            lines.append("IPAddressAllow=localhost")
    if profile.wanted_by:
        lines += ["", "[Install]", *(f"WantedBy={unit}" for unit in profile.wanted_by)]
    lines.append("")
    return "\n".join(lines)


def governed_units() -> tuple[str, ...]:
    """The units the activation controller governs, from the library."""

    return tuple(definition.name for definition in CORE_UNITS)
