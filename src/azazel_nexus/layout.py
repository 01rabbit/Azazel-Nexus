"""Where the node keeps things, as data rather than as prose (#28).

`docs/IMPLEMENTATION_SPEC.md` §3 gives the filesystem layout and calls its
permissions "mandatory defaults". A mandatory default that lives only in a
document is a default until the first installer that disagrees with it, and
nothing notices. So the layout is declared here and the installer is checked
against this declaration rather than against the document's good intentions.

Two properties matter and both are refusals rather than conventions:

*The layout is creatable without root.* `create_layout` takes a root, so the
same declaration that describes `/var/lib/azazel` can be materialised under a
temporary directory in a test. A layout that can only be exercised on the
target host is a layout that is exercised for the first time in production.

*Modes are part of the declaration, not of the installer.* `run/` is
traversal-only (`0711`), and each daemon socket directory uses setgid so Linux
assigns the reviewed operator group without granting daemons `CAP_CHOWN`. The
installer copies these numbers; it does not choose them.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

__all__ = ["LAYOUT", "PathSpec", "create_layout", "spec_for"]


@dataclass(frozen=True)
class PathSpec:
    """One directory the node requires, and why it has the mode and owner it has.

    `owner` and `group` are part of the declaration for the same reason the
    mode is: a directory the installer creates and nobody assigns is a
    directory owned by whoever ran the installer. The daemons run under their
    own accounts (§3), so which account may write where is the difference
    between least privilege and a set of directories that happen to work
    because everything is root.
    """

    path: str
    mode: int
    purpose: str
    owner: str = "root"
    group: str = "root"

    def __post_init__(self) -> None:
        if not self.path.startswith("/"):
            raise ValueError(
                f"{self.path!r} is not absolute; the layout describes where a "
                "node keeps things on the host, which is not a relative question"
            )
        # Set-group-ID preserves the reviewed reader group on trust and socket
        # directories. Linux assigns new children the declared reader/operator
        # group without granting the daemon CAP_CHOWN. Other special
        # permission bits are deliberately not part of this layout language.
        if (
            not 0 <= self.mode <= 0o2777
            or self.mode & ~0o2777
            or self.mode & 0o1000
        ):
            raise ValueError(f"{self.mode:o} is not a directory mode")
        if not self.purpose.strip():
            raise ValueError(
                f"{self.path!r} has no stated purpose; a directory nobody can "
                "say the reason for is a directory nobody can say the mode for"
            )
        for field_name in ("owner", "group"):
            if not str(getattr(self, field_name)).strip():
                raise ValueError(
                    f"{self.path!r} names no {field_name}; it would then belong "
                    "to whoever ran the installer"
                )
        if self.group != "root" and not self.mode & 0o070:
            raise ValueError(
                f"{self.path!r} is grouped to {self.group!r} and gives the "
                f"group nothing ({self.mode:04o}); a group that grants no "
                "access is a group that explains nothing"
            )


#: The CORE subset of `IMPLEMENTATION_SPEC.md` §3.
#:
#: Unconditionally installed directories only. The Mission Pack store under
#: /data is provisioned separately by tools/provision_mission_read.py: adding it
#: here would let create_layout create state before the encrypted mount check.
#: Its reader modes and conditional creation are covered by installer tests.
LAYOUT = (
    PathSpec("/etc/azazel/mio-profile", 0o700, "reviewed proposal signature for entryd; never proposal bytes"),
    PathSpec("/etc/azazel", 0o755, "node configuration; world-readable by design"),
    PathSpec(
        "/etc/azazel/commissioning",
        0o750,
        "operator-confirmed role bindings and the read-only inventory",
        group="azcommission",
    ),
    PathSpec(
        "/etc/azazel/bootstrap",
        0o700,
        "root-private administrator declarations, approvals and selected-file manifest",
    ),
    PathSpec(
        "/etc/azazel/activation",
        0o700,
        "root-private activation policy and installed observe-baseline approval",
    ),
    PathSpec(
        "/etc/azazel/systemd",
        0o755,
        "unit drop-ins installed by packages",
    ),
    PathSpec("/var/lib/azazel", 0o711, "small mutable state; private traversal only"),
    PathSpec(
        "/var/lib/azazel/edge-core",
        0o700,
        "private Edge event log and release ledger; no imported enforcement state",
        owner="azedge",
    ),
    PathSpec(
        "/var/lib/azazel/run",
        0o711,
        "socket traversal only; daemon-specific leaves enforce socket access",
    ),
    PathSpec(
        "/var/lib/azazel/run/audit",
        0o2710,
        "audit socket leaf; daemon-owned with operator-group socket inheritance",
        owner="azaudit",
        group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/run/audit-submit",
        0o2710,
        "explainer's append-only audit socket; no operator socket access",
        owner="azaudit",
        group="azaudit-submit",
    ),
    PathSpec(
        "/var/lib/azazel/run/audit-status",
        0o2750,
        "auditd's capacity snapshot; operator-readable sizes and counts, no records",
        owner="azaudit",
        group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/run/commission",
        0o2710,
        "commission socket leaf; daemon-owned with operator-group socket inheritance",
        owner="azcommission",
        group="azazel-operator",
    ),
    PathSpec("/var/lib/azazel/edge-gateway", 0o700, "gateway Edge private state", owner="azedgegateway"),
    # The Edge-directed decoy (ADR-0029). Its records (time, port, username,
    # password length; never a password), pruned after 30 days by the decoy.
    PathSpec("/var/lib/azazel/decoy-records", 0o2750,
             "Edge-directed decoy contact records (30 days)", owner="azlure", group="azlure"),
    # The decoy's SSH host key, generated by the decoy on first start.
    PathSpec("/var/lib/azazel/decoy-state", 0o700,
             "Edge-directed decoy private state (SSH host key)", owner="azlure"),
    # The WAN Suricata's EVE alerts, which Edge reads (group azedge).
    PathSpec("/var/lib/azazel/wan-suricata", 0o2750,
             "WAN Suricata alerts for the Edge-directed decoy", owner="azwanids", group="azedge"),
    PathSpec("/run/azazel-gateway-observation", 0o755, "gateway route lifetime", owner="azgatewaywatch", group="azgatewaywatch"),
    PathSpec("/run/azazel-gateway-observation/source", 0o2750, "protected acquisition descriptor", owner="azgatewaywatch", group="azedgegateway"),
    PathSpec("/run/azazel-gateway-source-proof", 0o2755, "live gateway capture witness", owner="azgatewaycapture", group="azgatewaycapture"),
    # Console re-commissioning (ADR-0031): the root helper's results and the
    # payload copies az-opsd offers for download. Tmpfs: gone at the next boot.
    PathSpec("/run/azazel-recommission", 0o2750,
             "re-commissioning helper results for az-opsd", group="azops"),
    PathSpec("/run/azazel-observation", 0o755,
             "boot-local veto state and sanitized observation readiness", owner="azobserve", group="azobserve"),
    PathSpec("/var/lib/azazel/edge-incidents", 0o2750,
             "read-only incident chains for explainer", owner="azintake", group="azincident-read"),
    PathSpec("/var/lib/azazel/incident-explain", 0o700,
             "private explanation records and cursor", owner="azexplain"),
    PathSpec("/var/lib/azazel/run/incident-explain-status", 0o2750,
             "operator-readable explanation liveness", owner="azexplain", group="azazel-operator"),
    PathSpec("/var/lib/azazel/edge-intake", 0o700,
             "private Edge evidence", owner="azintake"),
    PathSpec("/var/lib/azazel/run/edge-intake", 0o2710,
             "receive-only socket reachable by Edge", owner="azintake", group="azedge"),
    PathSpec("/var/lib/azazel/run/edge-intake-status", 0o2750,
             "operator-readable intake liveness", owner="azintake", group="azazel-operator"),
    PathSpec(
        "/var/lib/azazel/run/noc-status",
        0o2750,
        "the passive NOC observer's snapshot (U3); operator-readable counts "
        "and codes keyed by ifindex, no interface identity, written by aznoc",
        owner="aznoc",
        group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/run/units-status",
        0o2750,
        "the unit-state observer's snapshot (U2); operator-readable unit "
        "states of the packaged services, written by azprobe",
        owner="azprobe",
        group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/run/edge-probe",
        0o2750,
        "Edge probe result leaf; the probe owns it so its temp-file rename "
        "stays inside it, and the operator group may read the result",
        owner="azprobe",
        group="azazel-operator",
    ),
    # The read-only UI's copies (ADR-0007): one leaf per snapshot writer,
    # traversable only through `ui-read`. Each writer puts a byte-identical
    # copy of its operator snapshot here; setgid hands the file to `azui`,
    # which reads it and nothing else. No account joins `azazel-operator`.
    PathSpec(
        "/var/lib/azazel/run/ui-read",
        0o711,
        "parent of the read-only UI's snapshot copies; traversal only (ADR-0007)",
    ),
    PathSpec("/var/lib/azazel/run/ui-read/audit", 0o2750,
             "UI copy of auditd's capacity snapshot (ADR-0007)", owner="azaudit", group="azui"),
    PathSpec("/var/lib/azazel/run/ui-read/edge-intake", 0o2750,
             "UI copy of the intake liveness snapshot (ADR-0007)", owner="azintake", group="azui"),
    PathSpec("/var/lib/azazel/run/ui-read/incident-explain", 0o2750,
             "UI copies of the explainer's liveness and recent incidents (ADR-0007)",
             owner="azexplain", group="azui"),
    PathSpec("/var/lib/azazel/run/ui-read/knowledge", 0o2750,
             "UI copy of Knowledge Lite's status snapshot (ADR-0007)",
             owner="azknowledge", group="azui"),
    PathSpec("/var/lib/azazel/run/ui-read/mio", 0o2750,
             "UI copy of entryd's capability snapshot (ADR-0007)", owner="azmioentry", group="azui"),
    PathSpec("/var/lib/azazel/run/ui-read/units", 0o2750,
             "UI copy of the unit-state observer's snapshot (ADR-0007)", owner="azprobe", group="azui"),
    PathSpec("/var/lib/azazel/run/ui-read/noc", 0o2750,
             "UI copy of the passive NOC observer's snapshot (ADR-0007)", owner="aznoc", group="azui"),
    PathSpec("/var/lib/azazel/run/decoy-handoff", 0o2750,
             "The decoy's contacts for the intake, no username (ADR-0029 D6, Q12, Q13)",
             owner="azlure", group="azlure-intake"),
    PathSpec("/var/lib/azazel/run/ui-read/decoy-records", 0o2750,
             "UI copy of the decoy's record counts, counts only (ADR-0007, ADR-0029 D6)",
             owner="azlure", group="azui"),
    PathSpec("/var/lib/azazel/run/ui-read/mio-advice", 0o2750,
             "UI copy of the M.I.O. advice snapshot, advice only (ADR-0007, ADR-0030 D9)",
             owner="azmioadvice", group="azui"),
    PathSpec(
        "/var/lib/azazel/run/ui-login",
        0o2750,
        "read-only UI's one-use login code; the UI owns it, the operator "
        "group reads it with `azazel-nexus ui-login` (U5)",
        owner="azui",
        group="azazel-operator",
    ),
    # The operations service's socket (ADR-0028). systemd creates the socket
    # (`azazel-opsd.socket`: azops:azui 0660) in this directory; root owns
    # it and only the azui group may traverse it, so only az-ui can reach the
    # socket. No daemon writes here.
    PathSpec(
        "/var/lib/azazel/run/ops",
        0o710,
        "operator console operations socket; only the UI's own group azui "
        "may traverse it (ADR-0028)",
        owner="root",
        group="azui",
    ),
    PathSpec(
        "/var/lib/azazel/run/watchdog",
        0o2710,
        "watchdog socket leaf; daemon-owned with operator-group socket inheritance",
        owner="azwatch",
        group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/state",
        0o711,
        "service-state traversal only; each writer owns a private leaf",
    ),
    PathSpec(
        "/var/lib/azazel/state/audit",
        0o700,
        "auditd segmented hash chain",
        owner="azaudit",
        group="root",
    ),
    PathSpec(
        "/var/lib/azazel/state/auditd",
        0o700,
        "auditd refusal records, isolated from segmented chain inputs",
        owner="azaudit",
        group="root",
    ),
    PathSpec(
        "/var/lib/azazel/state/commission",
        0o700,
        "commissiond repin ledger, confirmation snapshots and refusal records",
        owner="azcommission",
        group="root",
    ),
    PathSpec(
        "/var/lib/azazel/state/watchdog",
        0o700,
        "watchdog fence and refusal records",
        owner="azwatch",
        group="root",
    ),
    PathSpec(
        "/var/lib/azazel/state/ops",
        0o700,
        "operations ledger: hash-chained records of every console operation "
        "(ADR-0028 D5); az-opsd only",
        owner="azops",
        group="root",
    ),
    PathSpec(
        "/var/lib/azazel/state/bootstrap",
        0o700,
        "root-private bootstrap deadlines, per-boot grant transactions and shared lock",
    ),
    PathSpec(
        "/var/lib/azazel/state/bootstrap-overlay",
        0o700,
        "isolated root-private journal for volatile helper unit overlays",
    ),
    PathSpec(
        "/var/lib/azazel/generations",
        0o700,
        "private staging trees; promoted, never edited in place",
    ),
    PathSpec(
        "/var/lib/azazel/bootstrap-generations", 0o700,
        "bootstrap-only trees, isolated from operational generation selection",
    ),
    # No fetch, model, model-admission or locald paths: the local model path
    # was removed (ADR-0016). An older install's are refused as residue
    # (`retired_residue.MODEL_PATH`); their audit evidence is kept.
    PathSpec(
        "/var/lib/azazel/lite-trust",
        0o2750,
        "commissioner-promoted public trust generations; Lite consumer reads only",
        owner="azcommission",
        group="azknowledge",
    ),
    PathSpec(
        "/var/lib/azazel/state/mio", 0o700,
        "M.I.O. entry route ledger and refusals", owner="azmioentry",
    ),
    PathSpec(
        "/var/lib/azazel/state/mio-reference", 0o700,
        "M.I.O. playbook reference service ledger", owner="azmioref",
    ),
    # M.I.O. advice (ADR-0030): its hash-chained ledger of advice and of the
    # loop protocol's admissions and refusals, and its operator-readable
    # status snapshot. None of the removed model path's names (ADR-0016).
    PathSpec(
        "/var/lib/azazel/state/mio-advice", 0o700,
        "M.I.O. advice ledger and loop protocol admissions", owner="azmioadvice",
    ),
    PathSpec(
        "/var/lib/azazel/run/mio-advice-status", 0o2750,
        "M.I.O. advice snapshot; operator-readable, advice only",
        owner="azmioadvice", group="azazel-operator",
    ),
    # The root-owned model pin file (ADR-0030 D4). Absent means no model.
    PathSpec("/var/lib/azazel/run/incident-recent-advice", 0o2750,
             "the explainer's recent-incidents copy for M.I.O. advice (ADR-0030 Q3)",
             owner="azexplain", group="azincident-recent"),
    PathSpec("/etc/azazel/mio-advice", 0o755,
             "root-owned M.I.O. model pins: allowed model names and exact digests"),
    # The operator's M.I.O. settings (ADR-0028 D6 c): az-opsd writes them, the
    # advice unit reads them through its own group. They only narrow the pins.
    PathSpec("/var/lib/azazel/state/mio-settings", 0o2750,
             "operator's M.I.O. settings: route and model order, never a digest",
             owner="azops", group="azmioadvice"),
    PathSpec(
        "/var/lib/azazel/state/knowledge", 0o700,
        "Knowledge Lite daemon refusal records", owner="azknowledge",
    ),
    PathSpec(
        "/var/lib/azazel/run/mio-entry", 0o2710,
        "M.I.O. entry socket with operator group inheritance",
        owner="azmioentry", group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/run/mio-status", 0o2750,
        "entryd's capability snapshot (U2); operator-readable codes, the "
        "route ledger itself stays 0700",
        owner="azmioentry", group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/run/mio-advise", 0o2710,
        "explainer's advice-only M.I.O. entry socket; no operator socket access",
        owner="azmioentry", group="azmio-advise",
    ),
    PathSpec(
        "/var/lib/azazel/run/mio-reference", 0o2710,
        "M.I.O. playbook reference socket; only the entry service is admitted",
        owner="azmioref", group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/run/knowledge", 0o2710,
        "Knowledge Lite socket with operator group inheritance",
        owner="azknowledge", group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/run/knowledge-status", 0o2750,
        "Knowledge Lite's status snapshot (U2); operator-readable codes, no "
        "trust material",
        owner="azknowledge", group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/run/knowledge-read", 0o2710,
        "Knowledge Lite service client socket; no operator socket access",
        owner="azknowledge", group="azknowledge-read",
    ),
    PathSpec(
        "/var/lib/azazel/knowledge", 0o2750,
        "Knowledge Lite store with operator read access",
        owner="azknowledge", group="azazel-operator",
    ),
    PathSpec(
        "/var/lib/azazel/secrets",
        0o700,
        "root-only credential material; never readable by a daemon account",
    ),
)


def spec_for(path: str) -> Optional[PathSpec]:
    """The declaration for `path`, or `None` if the layout does not claim it."""

    for spec in LAYOUT:
        if spec.path == path:
            return spec
    return None


def create_layout(root: Path) -> tuple[Path, ...]:
    """Materialise the layout under `root`, modes included.

    Parents are created before children so that a child's mode is never
    inherited from an implicitly created parent -- `/var/lib/azazel/run` at
    `0711` under a `/var/lib/azazel` that `mkdir(parents=True)` created at the
    process umask would be a boundary set by whatever the shell happened to
    have configured.
    """

    created = []
    for spec in sorted(LAYOUT, key=lambda s: s.path.count("/")):
        target = root / spec.path.lstrip("/")
        target.mkdir(parents=True, exist_ok=True)
        target.chmod(spec.mode)
        created.append(target)
    return tuple(created)
