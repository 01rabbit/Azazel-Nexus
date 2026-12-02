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

import ipaddress
import re
from dataclasses import dataclass, field, replace
from typing import Mapping, Sequence

from azazel_nexus.activation import (
    ACTIVATION_CONTROLLER_UNIT,
    CORE_UNITS,
)

from azazel_nexus.layout import LAYOUT
from azazel_nexus_runtime.launch_environment import BOOTSTRAP_UNSET_ENVIRONMENT
from azazel_nexus_runtime.activation_markers import grant_marker_path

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
    "RECHECK_PERIOD",
    "RECHECK_PROFILES",
    "RECHECK_TIMER",
    "RECHECK_UNIT",
    "RECHECK_UNIT_FILES",
    "render_observer_timer",
    "render_recheck_timer",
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

#: The periodic recheck of the Knowledge Context broker's grant (stop
#: contract): a oneshot run by its own timer. It is not governed (outside
#: `CORE_UNITS`, `GRANTABLE_UNITS` and every approval scope), is required by
#: nothing, and requires neither the controller nor the broker. The one
#: thing it can do is withdraw and stop that one broker.
RECHECK_UNIT = "azazel-activation-recheck.service"
RECHECK_TIMER = "azazel-activation-recheck.timer"
RECHECK_PERIOD = "30s"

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
UI_UNIT = "azazel-ui.service"
UI_SOCKET = "azazel-ui.socket"
UI_LISTEN_STREAM = "127.0.0.1:8443"
UI_LOGIN_DIRECTORY = "/var/lib/azazel/run/ui-login"

#: Keys no profile may put in `ServiceProfile.extra`: every shared key, and the
#: identity, capability, address-family, system-call and path settings the
#: declaration renders from its own fields. Not
#: `ReadOnlyPaths=`: it narrows, and `azazel-mio-locald.service` states it
#: in `extra` on purpose.
_RESERVED_EXTRA_KEYS = frozenset({key for key, _ in SHARED_HARDENING}) | {
    "User", "Group", "SupplementaryGroups", "DynamicUser", "ExecStart",
    "CapabilityBoundingSet", "AmbientCapabilities", "SystemCallFilter",
    "RestrictAddressFamilies", "ReadWritePaths",
    "InaccessiblePaths", "BindPaths", "BindReadOnlyPaths",
    # The contextd allowance has one source (`render_unit(egress_allow=)`).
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
    #: does own something there names its own leaf (`azazel/mio`,
    #: `azazel/remote`, ...), never the bare `azazel` (#206 P6): when that
    #: name was shared, the controller -- which sends READY and exits within
    #: milliseconds -- removed `/run/azazel` exactly as the granted loop units
    #: ordered after it set up their execution directories, and they failed
    #: with 233/RUNTIME_DIRECTORY. For a nested name systemd creates the
    #: parents root-owned 0755 and removes only the leaf on stop.
    runtime_directory: str = ""
    runtime_directory_mode: str = "0750"
    extra: tuple[tuple[str, str], ...] = ()
    rationale: str = ""
    #: Whether this unit is the artifact fetch service.
    #:
    #: Exactly one profile sets it, and setting it is the only way an
    #: internet address family may appear below. It is a field rather than a
    #: list of exempt unit names because a unit that wanted egress has to be
    #: *declared* as the fetcher -- and `test_runtime_hardening.py` asserts
    #: that at most one profile is, so a second would be a diff a reviewer
    #: sees rather than a set that grew.
    #:
    #: It does **not** open the address range. `IPAddressDeny=any` still
    #: applies; the addresses a fetcher may reach arrive as a commissioning
    #: drop-in built from the Source Registry, so shipping this unit ships a
    #: service that can reach nothing.
    is_artifact_fetcher: bool = False
    #: Whether this unit is the local model runtime host.
    #:
    #: Same containment discipline as `is_artifact_fetcher`, for the opposite
    #: hazard. The fetcher may reach the network and may not run a program;
    #: this one may run a program -- from `model_runtime.RUNTIMES`, which is
    #: pinned -- and may reach nothing.
    #:
    #: Setting it **requires** the resource ceilings below, because a process
    #: this node did not write is a process whose appetite this node did not
    #: choose. A host declared without them cannot be built, so the ceilings
    #: cannot be dropped in a refactor that keeps the flag.
    is_model_host: bool = False
    #: Whether this unit is the remote inference transport.
    #:
    #: The third and last exemption kind, and the one that carries the most:
    #: the fetcher pulls public bytes **in**, this pushes what the node
    #: **saw** out. It is a separate flag rather than reuse of
    #: `is_artifact_fetcher` precisely so that the fetcher's account,
    #: allowlist and egress exception are not the ones this runs under.
    #:
    #: Like the fetcher it may take an internet address family, and like the
    #: fetcher it still carries `IPAddressDeny=any`: the addresses it may
    #: reach arrive as a commissioning drop-in built from the signed Provider
    #: Registry, so shipping this unit ships a service that can reach nothing.
    is_inference_transport: bool = False
    #: Dedicated Knowledge context client. This is a distinct authority from
    #: artifact acquisition and remote inference; its shipped unit keeps
    #: IPAddressDeny=any and has no static IPAddressAllow entry.
    is_knowledge_context_transport: bool = False
    #: Extra systemd unit conditions, rendered in declaration order.
    conditions: tuple[tuple[str, str], ...] = ()
    default_dependencies: bool = True
    before: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    #: Explicit supplementary groups for the controller and trust publisher.
    supplementary_groups: tuple[str, ...] = ()
    #: Capability bounding set override; empty means the shared empty set.
    #: AmbientCapabilities stays empty for every unit (uid 0 gains the
    #: bounding-set capabilities on exec; nothing is granted to non-root).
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
                      or self.unit in (UI_UNIT, RECHECK_UNIT))
        if self.wanted_by != (() if no_install else ("multi-user.target",)):
            raise ValueError(
                f"{self.unit}: only the operator observers, {RECHECK_UNIT} "
                f"and {UI_UNIT} have no [Install] section")
        if not self.address_families:
            raise ValueError(
                f"{self.unit} declares no address family. `AF_UNIX` at least "
                "is required to be reachable at all, and a unit whose families "
                "are unstated inherits whatever systemd's default is"
            )
        reaches_network = (self.is_artifact_fetcher or self.is_inference_transport
                           or self.is_knowledge_context_transport)
        forbidden = {"AF_PACKET"} | (
            set() if reaches_network else {"AF_INET", "AF_INET6"}
        )
        overlap = sorted(set(self.address_families) & forbidden)
        if overlap:
            raise ValueError(
                f"{self.unit} would be allowed {overlap}. Nothing in this "
                "product listens on a network, and a daemon that could open "
                "an internet socket makes `IPAddressDeny=any` the only thing "
                "standing between it and one"
            )
        if reaches_network and not (
            set(self.address_families) & {"AF_INET", "AF_INET6"}
        ):
            raise ValueError(
                f"{self.unit} is declared a network-reaching service and is "
                "allowed no internet address family. An exemption nothing uses "
                "is a hole held open for nothing"
            )
        roles = [
            name
            for name, held in (
                ("artifact fetcher", self.is_artifact_fetcher),
                ("model host", self.is_model_host),
                ("inference transport", self.is_inference_transport),
                ("Knowledge Context transport", self.is_knowledge_context_transport),
            )
            if held
        ]
        if len(roles) > 1:
            raise ValueError(
                f"{self.unit} would hold {roles} at once. Pulling public bytes "
                "in, running a program, and pushing what this node observed "
                "out are three acts with three blast radii; a unit holding two "
                "of them is a node where one compromise is two"
            )
        # No unit holds CAP_SYS_ADMIN or CAP_NET_ADMIN: nothing in this
        # product creates a namespace or changes the host's network.
        held = sorted(set(self.capability_bounding_set) & {"CAP_SYS_ADMIN", "CAP_NET_ADMIN"})
        if held:
            raise ValueError(f"{self.unit}: {held} is held by no unit")
        if self.unit == UI_UNIT:
            self._check_ui_unit()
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
        if self.is_model_host:
            settings = dict(self.extra)
            # What a unit file can state without a measurement: a share of
            # the CPU, a process ceiling, a file-size ceiling, and no network
            # stack at all.
            missing = [
                key
                for key in ("CPUQuota", "TasksMax", "LimitFSIZE", "PrivateNetwork")
                if key not in settings
            ]
            if missing:
                raise ValueError(
                    f"{self.unit} hosts a model runtime and declares no "
                    f"{missing}. An unbounded provider decides how much of "
                    "this node the deterministic path gets"
                )
            if settings["PrivateNetwork"] != "yes":
                raise ValueError(
                    f"{self.unit} hosts a model runtime and is not on a "
                    "private network namespace. A model that can open a "
                    "connection is a model that can carry what it was shown"
                )
            # MemoryMax is an aggregate safety ceiling, never evidence of
            # fit. Admission still derives qualified provider needs from HG-05.
            # `RuntimeMaxSec` bounds how long the **unit** runs. The deadline
            # this product needs bounds one inference. Putting the inference
            # deadline on the host would terminate a healthy long-running
            # service on a timer and call it a failure -- a restart loop
            # indistinguishable, from the journal, from a provider that keeps
            # dying.
            forbidden = [
                key for key in ("RuntimeMaxSec",) if key in settings
            ]
            if forbidden:
                raise ValueError(
                    f"{self.unit} states {forbidden} in its unit file. Those "
                    "are per-provider bounds derived from a measurement this "
                    "node does not have, and a static value for either is an "
                    "invented one. They belong to the scope one provider runs "
                    "in, not to the host"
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
                and self.unit not in (ACTIVATION_CONTROLLER_UNIT, RECHECK_UNIT)):
            raise ValueError(
                "grant markers are writable only by the activation controller "
                "and its recheck")
        outside = sorted((set(self.read_write_paths)
                          | set(self.optional_read_write_paths)) - declared)
        if outside:
            raise ValueError(
                f"{self.unit} would write to {outside}, which the filesystem "
                "layout does not declare. A writable path nobody declared is a "
                "path nobody set the mode or the owner of"
            )
        # root is the controller's and its recheck's, and no other unit's:
        # another root unit is a diff a reviewer sees, not a profile that
        # quietly chose an account.
        if self.account == "root" and self.unit not in ROOT_UNITS:
            raise ValueError(
                f"{self.unit} would run as root; only {', '.join(ROOT_UNITS)} do"
            )
    def _check_ui_unit(self) -> None:
        """The read-only operator UI (U5), pinned whole.

        Its own account (`azui`) with no supplementary group at all -- not
        `azazel-operator`, not a daemon's socket group -- so it can reach no
        daemon socket and read only what any account may. `AF_UNIX` only and
        `PrivateNetwork=yes`: it accepts on the loopback socket systemd
        passes (`UI_SOCKET`) and can open no internet socket and has no
        network of its own. It writes only the login-code leaf. It requires
        only its own socket, is not governed (no grant marker), and has no
        `[Install]` section.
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
        if (self.is_artifact_fetcher or self.is_model_host
                or self.is_inference_transport or self.is_knowledge_context_transport):
            raise ValueError(f"{self.unit} holds no network role")


#: The governed units that start only with this boot's grant marker (#206
#: §5): the six loop units, and the four other `Requires=` dependents of the
#: controller (watchdog, fetch, local and remote model hosts), for which no
#: pass writes a marker, so the controller's READY can never release a stale
#: queued start of theirs. Not auditd or commissiond: the supporting-only
#: bootstrap starts those and writes no marker; they stay masked on the
#: ordinary path and are bound to the controller (`BindsTo=`).
GRANT_MARKER_UNITS = (
    "azazel-auditd-loop.service",
    "azazel-edge-core.service",
    "azazel-edge-intaked.service",
    "azazel-edge-probed.service",
    "azazel-incident-explaind.service",
    "azazel-knowledge-lited.service",
    "azazel-mio-contextobsd.service",
    "azazel-mio-entryd.service",
    "azazel-mio-locald.service",
    "azazel-mio-referenced.service",
    "azazel-mio-remoted.service",
    "azazel-knowledge-contextd.service",
    "azazel-model-fetchd.service",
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
    "azaudit",
    "azwatch",
    "azprobe",
    "azintake",
    "azexplain",
    "azedge",
    "azfetch",
    "azmio",
    "azmioentry",
    "azmioref",
    "azmioctx",
    "azremote",
    "azknowledgeegress",
    "azknowledge",
    # The passive NOC observer (U3). Not a specification service account:
    # no daemon classifies it as a service principal, and it is in no
    # socket group.
    "aznoc",
    "azui",
)


#: The units that run as root: the activation controller and its periodic
#: recheck (the same executable family and account, with a narrower sandbox).
ROOT_UNITS = (ACTIVATION_CONTROLLER_UNIT, RECHECK_UNIT)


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
               # up to 5 s for the pass lock, up to 20 s for the Knowledge Context
               # broker to stop), leaving 15 s for READY and its barrier.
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
        unit="azazel-model-fetchd.service",
        executable="/usr/libexec/azazel/az-model-fetchd",
        account="azfetch",
        description="Azazel-Nexus artifact fetch service",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/source-registry.md",
        address_families=("AF_UNIX", "AF_INET", "AF_INET6"),
        # Its staging tree and its own socket leaf (installer-owned
        # azfetch:azazel-operator 2710), never the whole run tree: partials,
        # ready handoffs and refusals all live under /var/lib/azazel/fetch,
        # and fetch.sock is the only thing it creates under run.
        read_write_paths=("/var/lib/azazel/fetch", "/var/lib/azazel/run/fetch"),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-model-fetchd.service"),
        is_artifact_fetcher=True,
        # Its own runtime directory, not the one shared with the operator
        # plane: the socket this service answers on is reachable only by
        # whatever is commissioned to ask for a fetch.
        runtime_directory="azazel/fetch",
        runtime_directory_mode="0750",
        extra=(
            # A transfer that fails repeatedly must not fill the journal with
            # the same refusal, and a journal nobody can read is a journal
            # nobody reads.
            ("LogRateLimitIntervalSec", "30"),
            ("LogRateLimitBurst", "50"),
            ("LogExtraFields", "AZ_SERVICE=model-fetch"),
        ),
        rationale=(
            "The only unit in this product allowed an internet address "
            "family, and the only one that needs one: it fetches model "
            "artifacts whose digest was declared before the connection was "
            "made. It is not root, it writes one directory, and it still "
            "carries IPAddressDeny=any -- the addresses it may reach arrive "
            "as a commissioning drop-in built from the signed Source "
            "Registry, so this unit as shipped can reach nothing. Adding a "
            "real endpoint is a change to commissioned data that is reviewed "
            "and signed, never a change to this file."
        ),
    ),
    ServiceProfile(
        unit="azazel-mio-remoted.service",
        executable="/usr/libexec/azazel/az-mio-remoted",
        account="azremote",
        description="Azazel-Nexus remote inference transport",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/remote-inference.md",
        address_families=("AF_UNIX", "AF_INET", "AF_INET6"),
        # Its own socket leaf (installer-owned azremote:azazel-operator
        # 2710), never the whole run tree.
        read_write_paths=("/var/lib/azazel/remote", "/var/lib/azazel/run/remote"),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-mio-remoted.service"),
        is_inference_transport=True,
        # Its own runtime directory. The socket that could send what this
        # node observed is not the socket everything else answers on, and it
        # is not the fetcher's.
        runtime_directory="azazel/remote",
        runtime_directory_mode="0750",
        extra=(
            # A provider that fails repeatedly must not fill the journal with
            # the same refusal, and a journal nobody can read is a journal
            # nobody reads.
            ("LogRateLimitIntervalSec", "30"),
            ("LogRateLimitBurst", "50"),
            ("LogExtraFields", "AZ_SERVICE=mio-remote"),
        ),
        rationale=(
            "The only unit that could send what this node observed, and it "
            "sends nothing: no Provider Registry is commissioned and no key "
            "holds the sanitizer role, so no provider symbol resolves and no "
            "envelope verifies. It is not root, it writes one directory, and "
            "it runs under its own account -- never the fetcher's and never "
            "the local runtime's. azfetch pulls public bytes in; azremote "
            "pushes what this node saw out; a node where one credential did "
            "both is a node where one compromise is two. IPAddressDeny=any "
            "stays on it: the addresses it may reach arrive as a "
            "commissioning drop-in built from the signed Provider Registry, "
            "so this unit as shipped can reach nothing."
        ),
    ),
    ServiceProfile(
        unit="azazel-mio-locald.service",
        executable="/usr/libexec/azazel/az-mio-locald",
        account="azmio",
        description="Azazel-Nexus local model runtime host",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/mio-local-runtime.md",
        address_families=("AF_UNIX",),
        # Its own socket leaf, never the whole run tree: the installer owns
        # /var/lib/azazel/run/mio as azmio:azazel-operator 2710, and nothing
        # else under /var/lib/azazel/run -- including the legacy unattested
        # core-reserve.json -- is this service's to write.
        read_write_paths=("/var/lib/azazel/mio", "/var/lib/azazel/run/mio"),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-mio-locald.service"),
        is_model_host=True,
        # Not `azknowledge-context-client`: the Knowledge Context broker is
        # asked by the model-free context observation unit, never by the one
        # unit that could start a model process (#439).
        supplementary_groups=("azknowledge-read", "azmission-read"),
        # Its own runtime directory. The socket that could start a process is
        # not the socket everything else answers on.
        runtime_directory="azazel/mio",
        runtime_directory_mode="0750",
        extra=(
            ("ExecStartPre", "+/usr/libexec/azazel/az-mio-identity"),
            # Fixed host safety limits; measured admission remains independent.
            ("ReadOnlyPaths", "-/etc/azazel/model-admission"),
            ("ReadOnlyPaths", "-/etc/azazel/operator-trust"),
            ("ReadOnlyPaths", "-/var/lib/azazel/models"),
            ("ReadOnlyPaths", "-/etc/azazel/mission-pack.json"),
            ("ReadOnlyPaths", "-/data/azazel/mission-packs"),
            # Two bounded 120s startups plus verification; not an inference deadline.
            ("TimeoutStartSec", "300s"),
            # Aggregate safety ceiling for daemon + both children, not HG-05 evidence.
            ("MemoryMax", "4G"),
            ("MemorySwapMax", "0"),
            ("CPUQuota", "40%"),
            ("TasksMax", "64"),
            ("LimitFSIZE", "16777216"),
            # On top of IPAddressDeny=any, which every unit here carries.
            # `IPAddressDeny` is a filter; this is no network stack at all.
            ("PrivateNetwork", "yes"),
            # A provider that fails in a loop must not fill the journal with
            # the same refusal, and a journal nobody can read is a journal
            # nobody reads.
            ("LogRateLimitIntervalSec", "30"),
            ("LogRateLimitBurst", "50"),
            ("LogExtraFields", "AZ_SERVICE=mio-local"),
        ),
        rationale=(
            "The only unit that could ever start a model process, and it "
            "starts none until HG-05 and operator approval pass. Exactly one "
            "runtime is pinned in model_runtime.py. It is not root, it writes one "
            "directory, it has no network namespace at all, and it runs under "
            "its own account -- never the fetcher's. azfetch may reach the "
            "network and may not run a program; azmio may run one program "
            "from a fixed list and may reach nothing. Adding a runtime is a "
            "reviewed change to this package, never commissioned data: an "
            "endpoint is a fact about a deployment, and a binary is a thing "
            "that executes."
        ),
    ),
    ServiceProfile(
        unit="azazel-knowledge-contextd.service",
        executable="/usr/libexec/azazel/az-knowledge-contextd",
        account="azknowledgeegress",
        description="Azazel-Nexus optional Knowledge Context egress broker",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/knowledge-context-consumer.md",
        address_families=("AF_UNIX", "AF_INET", "AF_INET6"),
        read_write_paths=("/var/lib/azazel/state/knowledge-context",
                          "/var/lib/azazel/run/knowledge-context"),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-knowledge-contextd.service"),
        is_knowledge_context_transport=True,
        # The stop profile: when the controller withdraws the grant it sends
        # StopUnit, and the broker must be gone soon after. SIGTERM to the
        # whole control group, ten seconds, then SIGKILL (also for a stop
        # that times out). The broker also refuses a request or an answer
        # once its grant marker is gone (knowledge_contextd), so the
        # seconds between the withdrawal and the exit adopt nothing new.
        extra=(("KillMode", "control-group"),
               ("TimeoutStopSec", "10s"),
               ("KillSignal", "SIGTERM"),
               ("FinalKillSignal", "SIGKILL"),
               ("SendSIGKILL", "yes"),
               ("LogRateLimitIntervalSec", "30"),
               ("LogRateLimitBurst", "30"),
               ("LogExtraFields", "AZ_SERVICE=knowledge-context")),
        rationale=(
            "The dedicated optional Knowledge Context broker is separate from "
            "the M.I.O. local runtime, remote inference, and artifact fetcher. "
            "It may use network address families only after commissioning; "
            "IPAddressDeny=any remains in force and this package supplies no "
            "IPAddressAllow entry; a deployment may add exactly one, derived "
            "from the signed registry peer by az-knowledge-context-egress. The local socket is restricted to the "
            "model-free context observation unit by its dedicated group and its one "
            "service account. It has no model, enforcement, or "
            "Knowledge store write access."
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
        unit="azazel-edge-core.service",
        executable="/opt/azazel/edge-core/bin/azazel-edge-core",
        account="azedge",
        description="Azazel-Nexus observe-only Edge Core",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/edge-package-verification.md",
        address_families=("AF_UNIX",),
        read_write_paths=("/var/lib/azazel/edge-core",),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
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
        optional_read_write_paths=("/var/lib/azazel/run/ui-read/incident-explain",),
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
        after=(ACTIVATION_CONTROLLER_UNIT,),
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
        # `azmio-contextobs`: the context observation socket's own group,
        # which no other unit carries (#439).
        supplementary_groups=("azazel-operator", "azmio-contextobs"),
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
            "no network namespace. Model execution stays with the model host "
            "and its own wiring and admission, which this unit neither needs "
            "nor satisfies."
        ),
    ),
    ServiceProfile(
        unit="azazel-mio-contextobsd.service",
        executable="/usr/libexec/azazel/az-mio-contextobsd",
        account="azmioctx",
        description="Azazel-Nexus M.I.O. observation-origin Knowledge Context service",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/knowledge-context-consumer.md",
        address_families=("AF_UNIX",),
        # Its own refusal ledger leaf and socket leaf. No model store, model
        # admission, operator trust or Mission Pack path: what it asks is
        # built from the relayed frame alone (#439).
        read_write_paths=(
            "/var/lib/azazel/state/mio-contextobs", "/var/lib/azazel/run/mio-contextobs",
        ),
        after=(ACTIVATION_CONTROLLER_UNIT,),
        requires=(ACTIVATION_CONTROLLER_UNIT,),
        conditions=_grant_condition("azazel-mio-contextobsd.service"),
        # The broker's client group and nothing else.
        supplementary_groups=("azknowledge-context-client",),
        extra=(
            ("PrivateNetwork", "yes"),
            ("TimeoutStartSec", "30s"),
            ("MemoryMax", "256M"),
            ("MemorySwapMax", "0"),
            ("TasksMax", "16"),
            ("LimitNOFILE", "256"),
            ("LimitFSIZE", "16777216"),
            ("LogRateLimitIntervalSec", "30"),
            ("LogRateLimitBurst", "50"),
            ("LogExtraFields", "AZ_SERVICE=mio-contextobs"),
        ),
        rationale=(
            "The one account the Knowledge Context broker serves. It answers the "
            "entry service alone, asks the broker only for the observed ATT&CK "
            "technique ids and re-runs the model-free core. It runs no model, holds "
            "no model, admission or mission path, starts no process and has no "
            "network namespace."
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
UNGOVERNED_PROFILES: tuple[ServiceProfile, ...] = (_edge_probe_preflight(),)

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
            "GetUnit and Properties.Get and refuses every other call, and "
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

#: The periodic recheck of the Knowledge Context broker's grant. Root like the
#: controller, with the controller's sandbox minus its two writable paths
#: under /etc and /run/systemd (it never publishes a unit file; mask and
#: reload are manager calls), and with the writes narrowed to the state
#: directory and the markers' directory.
RECHECK_PROFILES: tuple[ServiceProfile, ...] = (
    ServiceProfile(
        unit=RECHECK_UNIT,
        executable="/usr/libexec/azazel/az-activation-recheck",
        account="root",
        description="Azazel-Nexus activation recheck",
        documentation="https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/activation-observe-baseline.md",
        address_families=("AF_UNIX", "AF_NETLINK"),
        read_write_paths=("/var/lib/azazel/state",),
        optional_read_write_paths=("/run/azazel-activation",),
        # Ordering only: it does not wait for, require or pull in the
        # controller or the broker. It also takes the controller's pass lock
        # and does nothing when the controller holds it.
        after=(ACTIVATION_CONTROLLER_UNIT,),
        unit_type="oneshot",
        supplementary_groups=("azazel-operator",),
        capability_bounding_set=("CAP_DAC_READ_SEARCH",),
        extra=(("TimeoutStartSec", "40s"), ("TimeoutStopSec", "10s"),
               ("KillMode", "control-group"),
               ("KillSignal", "SIGTERM"), ("FinalKillSignal", "SIGKILL"),
               ("SendSIGKILL", "yes"),
               ("SetLoginEnvironment", "no"),
               ("MemoryPressureWatch", "off"),
               ("UnsetEnvironment", " ".join(BOOTSTRAP_UNSET_ENVIRONMENT))),
        wanted_by=(),
        rationale=(
            "Runs once per period of azazel-activation-recheck.timer and "
            "withdraws the Knowledge Context broker's grant when the pass "
            "would no longer grant it: an expired or revoked approval, lost "
            "health or evidence. It evaluates the same inputs as the "
            "controller without deciding for any other unit, and only "
            "narrows: it removes the broker's marker, masks it, reloads the "
            "manager and stops that one unit. It is root with the "
            "controller's single capability and group, writes only the "
            "state directory and the markers' directory, and does not "
            "publish unit files. It is not governed, has no [Install] "
            "section, and requires neither the controller nor the broker"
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
            "Read-only operator UI. It shows what azazel-nexus status --json "
            "and setup --json show and performs no action: no confirmation, "
            "approval, start or stop. It accepts on the loopback socket "
            "azazel-ui.socket passes and never creates a socket of an internet "
            "family: AF_UNIX only and PrivateNetwork=yes. It runs as azui with "
            "no supplementary group, so it reaches no daemon socket. It reads "
            "the snapshot copies each writer puts in its run/ui-read leaf, "
            "whose group is azui (ADR-0007), and otherwise only what any "
            "account may; a source it cannot read is shown as permission "
            "denied. It writes only the login-code leaf, which the operator "
            "group reads. Not governed and required by no unit: stopping it "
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
ALL_PROFILES: tuple[ServiceProfile, ...] = (
    PROFILES + UNGOVERNED_PROFILES + OBSERVER_PROFILES
    + RECHECK_PROFILES + UI_PROFILES)

_GENERATED_HEADER = (
    "# Generated from azazel_nexus_runtime.hardening. Do not edit by hand:",
    "# tests/unit/test_runtime_hardening.py compares this file against what",
    "# the declaration renders, and a hand edit is a difference.",
    "#",
)

def render_recheck_timer() -> str:
    """`azazel-activation-recheck.timer`, byte for byte.

    Runs the recheck `RECHECK_PERIOD` after boot and then every period after
    it last started. Unlike the observers' timers this one is enabled by the
    installer (and by the preset): a stop that depends on an operator
    remembering to enable the timer is not a stop. `AccuracySec=1s` keeps the
    period from stretching to systemd's default minute. The period is a
    configured value, not a bound on how soon a loss is acted on.
    """

    return "\n".join((
        *_GENERATED_HEADER,
        f"# Runs {RECHECK_UNIT} every {RECHECK_PERIOD}. The recheck withdraws the Knowledge",
        "# Context broker's grant when the activation pass would no longer grant it.",
        "# Enabled by the installer and the preset; nothing requires or binds to it.",
        "",
        "[Unit]",
        "Description=Azazel-Nexus activation recheck period",
        "Documentation=https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/activation-observe-baseline.md",
        "",
        "[Timer]",
        f"OnBootSec={RECHECK_PERIOD}",
        f"OnUnitActiveSec={RECHECK_PERIOD}",
        "AccuracySec=1s",
        f"Unit={RECHECK_UNIT}",
        "",
        "[Install]",
        "WantedBy=timers.target",
        "",
    ))


#: The recheck's timer, with its rendering.
RECHECK_UNIT_FILES: tuple[tuple[str, str], ...] = (
    (RECHECK_TIMER, render_recheck_timer()),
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


def packaged_unit_files() -> tuple[tuple[str, str], ...]:
    """`(name, text)` of every file in `packaging/systemd/`, in order."""

    return tuple((profile.unit, render_unit(profile)) for profile in ALL_PROFILES) + (
        OBSERVER_UNIT_FILES + RECHECK_UNIT_FILES
        + UI_UNIT_FILES)


#: The one place a contextd egress allowance is validated (U49). The line is
#: a fixed format, `IPAddressAllow=<canonical ip>/<32|128>`: no CIDR input, no
#: free text, no second line.
EGRESS_ALLOW_KEY = "IPAddressAllow"
EGRESS_DIGEST_COMMENT = "# Egress allowance digest: "
_EGRESS_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def contextd_egress_line(address: str) -> str:
    """`IPAddressAllow=<ip>/<32|128>` for one registry address, or `ValueError`.

    The address must already be canonical (what the signed registry loader
    and the client use). Refused: unspecified, loopback, multicast,
    link-local, reserved and IPv4-mapped IPv6 addresses, any CIDR, any
    non-canonical spelling. Private and documentation ranges are allowed.
    """
    if type(address) is not str or not address or len(address) > 45:
        raise ValueError("egress address refused")
    if "/" in address or any(c.isspace() or c == "=" for c in address):
        raise ValueError("egress address refused")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise ValueError("egress address refused") from None
    if str(ip) != address:
        raise ValueError("egress address refused")
    if (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local
            or ip.is_reserved or (ip.version == 6 and ip.ipv4_mapped is not None)):
        raise ValueError("egress address refused")
    return f"{EGRESS_ALLOW_KEY}={address}/{32 if ip.version == 4 else 128}"


def render_unit(profile: ServiceProfile, *, egress_allow: str | None = None,
                egress_digest: str | None = None) -> str:
    """The unit file for one profile, byte for byte.

    Deterministic: every sequence is ordered by the declaration rather than by
    a set, so two runs produce the same file and the committed one can be
    compared against it.

    `egress_allow` (an address, never a directive) and `egress_digest` are
    accepted for the Knowledge Context broker only, and only together: the
    rendering then adds one `IPAddressAllow=` line after `IPAddressDeny=any`
    and a header comment carrying the allowance digest, so that the digest is
    part of the generation-hashed bytes.
    """

    if (egress_allow is None) != (egress_digest is None):
        raise ValueError("an egress allowance needs its address and digest together")
    allow_line = None
    if egress_allow is not None:
        if not profile.is_knowledge_context_transport:
            raise ValueError("only the Knowledge Context broker takes an egress allowance")
        allow_line = contextd_egress_line(egress_allow)
        if type(egress_digest) is not str or not _EGRESS_DIGEST.fullmatch(egress_digest):
            raise ValueError("egress allowance digest refused")

    lines = [
        "# Generated from azazel_nexus_runtime.hardening. Do not edit by hand:",
        "# tests/unit/test_runtime_hardening.py compares this file against what",
        "# the declaration renders, and a hand edit is a difference.",
        "#",
    ]
    for line in profile.rationale.split(". "):
        if line.strip():
            lines.append("# " + line.strip().rstrip(".") + ".")
    if allow_line is not None:
        lines += ["#", EGRESS_DIGEST_COMMENT + egress_digest]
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
        if key == "CapabilityBoundingSet" and profile.capability_bounding_set:
            value = " ".join(profile.capability_bounding_set)
        lines.append(f"{key}={value}")
        if key == "IPAddressDeny" and allow_line is not None:
            lines.append(allow_line)
    if profile.wanted_by:
        lines += ["", "[Install]", *(f"WantedBy={unit}" for unit in profile.wanted_by)]
    lines.append("")
    return "\n".join(lines)


def governed_units() -> tuple[str, ...]:
    """The units the activation controller governs, from the library."""

    return tuple(definition.name for definition in CORE_UNITS)
