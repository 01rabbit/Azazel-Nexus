"""What a pre-first-light install of a removed component could have left on a host.

Four components were removed and are installed and granted by nothing in
this build:

- Deception Lite (ADR-0012): its units, wrappers, AppArmor profiles, account,
  network namespace, firewall table and grant markers;
- the Knowledge Context full-node consumer (ADR-0013): the broker
  `azazel-knowledge-contextd`, the observation service
  `azazel-mio-contextobsd` and the root activation recheck with its timer,
  their wrappers, two accounts and two groups, the broker's commissioning
  directory and the two socket directories, and their grant markers;
- the remote inference transport (ADR-0014): `azazel-mio-remoted`, its
  wrapper, the `azremote` account and group, its Provider Registry directory
  and its socket directory, and its grant marker;
- the local model path (ADR-0016): the artifact fetcher
  `azazel-model-fetchd` and the local model host `azazel-mio-locald`, their
  wrappers (with locald's identity pre-start and the pinned `llama-server`),
  the `azfetch` and `azmio` accounts and groups, the fetcher's commissioning
  and hand-off directories, the model trees and the admission evidence
  store, the two socket directories, and their grant markers.

A unit may still be loaded or running after its file was deleted. Nothing in
this build manages any of it, so such a host is refused rather than left
half-managed:

- `packaging/install.sh` refuses to install. It runs
  `tools/retired_residue_live.py`, which adds to this module what only the
  running host can answer: the units systemd has loaded or is running, and
  the `inet azazel_decoy` table in the kernel's ruleset. A live check that
  cannot be made refuses on every host.
- the activation pass reports the node unhealthy (`activation_health`,
  checks `retired_deception`, `retired_knowledge_context`,
  `retired_remote_inference` and `retired_model_path`), so nothing is
  granted. At boot it checks the files, the running units' cgroups, the
  kernel's interfaces and profiles, and whether a firewall configuration
  would load the old table. It does not start tools: the live ruleset was
  checked by the installer, and the old table was never persisted by the
  product, so after the retirement's reboot it can come back only from such
  a configuration.

Every location is examined with an explicit `lstat`/`open`. Only "does not
exist" (`ENOENT`, `ENOTDIR`) counts as absent; any other error is reported as
a fixed `...:unverifiable` label and refuses like a finding.

Detection only. Nothing here stops, deletes or moves anything; the operator
retires the residue by the procedures in `docs/operations.md`. Audit
evidence is **not** residue: the decoy's evidence and refusal logs under the
intake's state directory, the broker's and the observation service's
ledgers under `var/lib/azazel/state/`, the remote opt-in records (the
route ledger's rows and entryd's `remote-consent` store under
`var/lib/azazel/state/mio`), the fetcher's refusal records under
`var/lib/azazel/fetch/partial`, locald's ledger under `var/lib/azazel/mio`
and the explainer's generation results and journal under its own state,
are kept where they are; this build never
removes them, and they never block.

Each finding is one of the fixed labels below, never text read from the
host, so a finding can be logged and shown without disclosing anything. The
module uses the standard library only: the installer runs it by path with
`-IS`, before anything is installed.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

__all__ = [
    "DECEPTION", "KNOWLEDGE_CONTEXT", "REMOTE_INFERENCE", "MODEL_PATH", "COMPONENTS",
    "LEGACY_UNITS", "Retired",
    "residue", "residue_of", "require_none", "require_no_deception",
    "require_no_knowledge_context", "require_no_remote_inference",
    "require_no_model_path", "main",
]

#: Where a unit file, a mask link or a drop-in directory for one could be.
_UNIT_DIRS = (
    "usr/lib/systemd/system",
    "lib/systemd/system",
    "etc/systemd/system",
    "run/systemd/system",
)
_MARKERS = "run/azazel-activation/granted"
_KERNEL_PROFILES = "sys/kernel/security/apparmor/profiles"
#: A running service has a cgroup of its own under the system slice.
_CGROUP_SLICE = "sys/fs/cgroup/system.slice"
#: Firewall configurations a loader reads at boot. The product never wrote
#: the decoy table into any of them; an operator might have.
_FIREWALL_FILES = (
    "etc/nftables.conf",
    "etc/nftables.d",
    "etc/iptables/rules.v4",
    "etc/iptables/rules.v6",
)
_NFT_TABLE = b"azazel_decoy"
_READ_LIMIT = 4 * 1024 * 1024


class _Unverifiable(Exception):
    """A location exists or might, and cannot be examined."""


def _present(path: Path) -> bool:
    """True if `path` exists (a dangling link included); raise if unknown."""
    try:
        os.lstat(path)
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR):
            return False
        raise _Unverifiable from None
    return True


def _read(path: Path) -> Optional[bytes]:
    """The file's bytes, None if absent; raise if it cannot be read whole."""
    try:
        with open(path, "rb") as stream:
            data = stream.read(_READ_LIMIT + 1)
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        raise _Unverifiable from None
    if len(data) > _READ_LIMIT:
        raise _Unverifiable
    return data


def _names(path: Path) -> Optional[list[str]]:
    """The entries of a directory, None if absent; raise if unreadable."""
    try:
        return sorted(os.listdir(path))
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        raise _Unverifiable from None


def _check(found: set[str], label: str, probe: Callable[[], bool]) -> None:
    try:
        if probe():
            found.add(label)
    except _Unverifiable:
        found.add(f"{label}:unverifiable")


def _database_has(root: Path, relative: str, name: str) -> bool:
    """Whether a `name:...` line is in a colon-separated database file."""
    data = _read(root / relative)
    prefix = name.encode("ascii") + b":"
    return data is not None and any(line.startswith(prefix) for line in data.splitlines())


@dataclass(frozen=True)
class Retired:
    """One removed component: the fixed places an older build left it."""

    #: The health check that refuses it (`activation_health.HEALTH_CHECKS`).
    check: str
    #: Unit files (with mask links and drop-ins), grant markers, and, for a
    #: service, its running cgroup.
    units: tuple[str, ...]
    #: Fixed paths, relative to the root, each its own label.
    paths: tuple[str, ...] = ()
    #: Accounts in `etc/passwd` (`account:NAME`).
    accounts: tuple[str, ...] = ()
    #: Groups in `etc/group` (`group:NAME`).
    groups: tuple[str, ...] = ()
    #: Further checks of the component's own (Deception: profiles, firewall).
    extra: Optional[Callable[[Path, set], None]] = None


def _deception_extra(root: Path, found: set[str]) -> None:
    def profile() -> bool:
        loaded = _read(root / _KERNEL_PROFILES)
        return loaded is not None and any(
            line.startswith(b"azazel-decoy") for line in loaded.splitlines())
    _check(found, f"{_KERNEL_PROFILES}:azazel-decoy", profile)

    for relative in _FIREWALL_FILES:
        def persisted(r=relative) -> bool:
            path = root / r
            try:
                info = os.lstat(path)
            except OSError as error:
                if error.errno in (errno.ENOENT, errno.ENOTDIR):
                    return False
                raise _Unverifiable from None
            if stat.S_ISDIR(info.st_mode):
                return any(_NFT_TABLE in (_read(path / name) or b"")
                           for name in (_names(path) or []))
            return _NFT_TABLE in (_read(path) or b"")
        _check(found, f"firewall-config:{relative}", persisted)


#: Deception Lite (ADR-0012).
DECEPTION = Retired(
    check="retired_deception",
    units=(
        "azazel-decoy-nsd.service",
        "azazel-decoy-netd.service",
        "azazel-decoyd.service",
        "azazel-decoy-verify.service",
        "azazel-decoy-verify.timer",
        "azazel-decoy-trip.target",
    ),
    paths=(
        "usr/libexec/azazel/az-decoy-netd",
        "usr/libexec/azazel/az-decoyd",
        "etc/apparmor.d/azazel-decoy-nsd",
        "etc/apparmor.d/azazel-decoy-netd",
        "etc/apparmor.d/azazel-decoy-verify",
        "etc/apparmor.d/azazel-decoyd",
        "run/netns/azazel-decoy",
        "sys/class/net/az-decoy-host0",
        "var/lib/azazel/decoy",
        "var/lib/azazel/run/decoy-intake",
    ),
    accounts=("azdecoy",),
    extra=_deception_extra,
)

#: The Knowledge Context full-node consumer and the activation recheck
#: (ADR-0013). Their ledgers under `var/lib/azazel/state/knowledge-context`
#: and `var/lib/azazel/state/mio-contextobs` are audit evidence, not residue.
KNOWLEDGE_CONTEXT = Retired(
    check="retired_knowledge_context",
    units=(
        "azazel-knowledge-contextd.service",
        "azazel-mio-contextobsd.service",
        "azazel-activation-recheck.service",
        "azazel-activation-recheck.timer",
    ),
    paths=(
        "usr/libexec/azazel/az-knowledge-contextd",
        "usr/libexec/azazel/az-mio-contextobsd",
        "usr/libexec/azazel/az-activation-recheck",
        # The broker's commissioning bundle (client credentials) and its
        # observation rule.
        "etc/azazel/knowledge-context",
        "var/lib/azazel/run/knowledge-context",
        "var/lib/azazel/run/mio-contextobs",
    ),
    accounts=("azknowledgeegress", "azmioctx"),
    groups=("azknowledgeegress", "azmioctx", "azknowledge-context-client",
            "azmio-contextobs"),
)

REMOTE_INFERENCE = Retired(
    check="retired_remote_inference",
    units=("azazel-mio-remoted.service",),
    paths=(
        "usr/libexec/azazel/az-mio-remoted",
        # The commissioned Provider Registry and the transport's socket leaf.
        # Not the opt-in records: they are under entryd's state and are kept.
        "var/lib/azazel/remote",
        "var/lib/azazel/run/remote",
    ),
    accounts=("azremote",),
    groups=("azremote",),
)

#: The local model path (ADR-0016): fetch, import, admission and inference.
#: Its audit evidence -- the fetcher's refusal records in `fetch/partial`,
#: locald's ledger in `var/lib/azazel/mio`, the explainer's generation
#: results and private journal -- is not residue: it is kept and never blocks.
MODEL_PATH = Retired(
    check="retired_model_path",
    units=("azazel-model-fetchd.service", "azazel-mio-locald.service"),
    paths=(
        "usr/libexec/azazel/az-model-fetchd",
        "usr/libexec/azazel/az-mio-locald",
        "usr/libexec/azazel/az-mio-identity",
        "usr/libexec/azazel/llama-server",
        # The fetcher's commissioning bundle (source registry, client
        # identity) and its unverified hand-off directory.
        "var/lib/azazel/fetch/commission",
        "var/lib/azazel/fetch/ready",
        # Model trees and the protected admission approval store.
        "var/lib/azazel/models",
        "etc/azazel/model-admission",
        # The two socket leaves.
        "var/lib/azazel/run/fetch",
        "var/lib/azazel/run/mio",
    ),
    accounts=("azfetch", "azmio"),
    groups=("azfetch", "azmio"),
)

COMPONENTS = (DECEPTION, KNOWLEDGE_CONTEXT, REMOTE_INFERENCE, MODEL_PATH)
#: Every legacy unit of every removed component, for the live check.
LEGACY_UNITS = tuple(unit for component in COMPONENTS for unit in component.units)


def _files(component: Retired, root: Path, found: set[str]) -> None:
    for directory in _UNIT_DIRS:
        for unit in component.units:
            for name in (unit, unit + ".d"):
                relative = f"{directory}/{name}"
                _check(found, relative, lambda r=relative: _present(root / r))
    for relative in component.paths:
        _check(found, relative, lambda r=relative: _present(root / r))

    try:
        markers = _names(root / _MARKERS) or []
    except _Unverifiable:
        found.add(f"{_MARKERS}:unverifiable")
        markers = []
    for unit in component.units:
        if unit in markers:
            found.add(f"{_MARKERS}/{unit}")

    for name in component.accounts:
        _check(found, f"account:{name}",
               lambda n=name: _database_has(root, "etc/passwd", n))
    for name in component.groups:
        _check(found, f"group:{name}",
               lambda n=name: _database_has(root, "etc/group", n))

    for unit in component.units:
        if unit.endswith(".service"):
            relative = f"{_CGROUP_SLICE}/{unit}"
            _check(found, f"running:{unit}", lambda r=relative: _present(root / r))

    if component.extra is not None:
        component.extra(root, found)


def residue_of(component: Retired, root: Path = Path("/")) -> tuple[str, ...]:
    """The fixed labels of one component's residue under `root`, sorted."""

    found: set[str] = set()
    _files(component, Path(root), found)
    return tuple(sorted(found))


def residue(root: Path = Path("/")) -> tuple[str, ...]:
    """The fixed labels of every removed component's residue, sorted.

    Files, cgroups, kernel interfaces and profiles, firewall configuration:
    what can be read without running anything. The installer adds the
    running systemd's and kernel ruleset's answers
    (`tools/retired_residue_live.py`); this runtime module starts nothing.
    """

    found: set[str] = set()
    for component in COMPONENTS:
        found.update(residue_of(component, root))
    return tuple(sorted(found))


def require_none(root: Path = Path("/")) -> None:
    """Raise when any removed component's residue is present."""

    if residue(root):
        raise RuntimeError("retired component residue present")


def require_no_deception(root: Path = Path("/")) -> None:
    """Raise when Deception Lite residue is present (health check)."""

    if residue_of(DECEPTION, root):
        raise RuntimeError("retired Deception Lite residue present")


def require_no_knowledge_context(root: Path = Path("/")) -> None:
    """Raise when Knowledge Context residue is present (health check)."""

    if residue_of(KNOWLEDGE_CONTEXT, root):
        raise RuntimeError("retired Knowledge Context residue present")


def require_no_remote_inference(root: Path = Path("/")) -> None:
    """Raise when remote inference transport residue is present (health check)."""

    if residue_of(REMOTE_INFERENCE, root):
        raise RuntimeError("retired remote inference residue present")


def require_no_model_path(root: Path = Path("/")) -> None:
    """Raise when local model path residue is present (health check)."""

    if residue_of(MODEL_PATH, root):
        raise RuntimeError("retired local model path residue present")


def main(argv: Optional[list[str]] = None) -> int:
    """`retired_residue.py [ROOT]`.

    Prints each label on its own line and exits 1 when anything is found, 0
    when nothing is, 2 on bad arguments.
    """

    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) > 1:
        print("usage: retired_residue [ROOT]", file=sys.stderr)
        return 2
    found = residue(Path(args[0]) if args else Path("/"))
    for label in found:
        print(label)
    return 1 if found else 0


if __name__ == "__main__":  # pragma: no cover - exercised through install.sh
    raise SystemExit(main())
