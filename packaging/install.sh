#!/bin/sh
# Install Azazel-Nexus: accounts, directories, units, and nothing running.
#
# IMPLEMENTATION_SPEC 2.3: installation MUST NOT start an operational network
# service. This script masks every governed unit and starts none. It enables
# the activation controller and the read-only Edge probe preflight for the
# next boot. The controller runs one fail-closed activation pass over the
# system D-Bus, verifies authenticated commissioning evidence against current
# inventory, and grants only the approved units whose required evidence and
# health checks pass.
#
# Everything below is checked against a declaration:
#   - the accounts against azazel_nexus_runtime.hardening.SYSTEM_ACCOUNTS
#   - the directories, modes and owners against azazel_nexus.layout.LAYOUT
#   - the units against what the hardening table renders
# by tests/unit/test_packaging.py and test_runtime_hardening.py. Editing one
# without the other fails CI, so the mandatory defaults in IMPLEMENTATION_SPEC
# 3 cannot drift away from the installer that is supposed to apply them.
set -eu
# Every mode below is meant to be the declared one, not the caller's. `install
# -d -m` and `install -m` already say so; the libexec wrappers' directory and
# anything a helper creates follow the process umask, and a root shell at 077
# left /usr/libexec/azazel at 0700 so that no unit could start (#525).
umask 022

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)

# Files and accounts are installed either way. The service-manager half --
# daemon-reload, mask, enable -- needs a running systemd, and there is no
# honest way to perform it without one.
#
# `--without-service-manager` performs everything else and says loudly that
# the rest did not happen. It is for a packaging or integration run, and the
# marker it prints is what keeps "did not run" from being read as "passed":
# tests/unit/test_e2e_harness.py refuses a report that counts a stage it
# skipped as a success.
#
# `--without-accounts` is the same idea for the half that needs root. Creating
# a system account and setting a directory's owner both do; a packaging or
# integration run on a machine where the caller is not root can do neither,
# and pretending otherwise would install directories whose ownership is
# whoever ran the script.
WITH_SERVICE_MANAGER=yes
WITH_ACCOUNTS=yes
WITH_GATEWAY=no
CHECK_POLICY_ONLY=no
OFFLINE_UPGRADE=no
FRESH_SKELETON=no
while [ "$#" -gt 0 ]; do
    argument=$1
    shift
    case "$argument" in
        --without-service-manager) WITH_SERVICE_MANAGER=no ;;
        --without-accounts) WITH_ACCOUNTS=no ;;
        --gateway) WITH_GATEWAY=yes ;;
        --check-redirect-policy-only) CHECK_POLICY_ONLY=yes ;;
        --fresh-skeleton) [ "$FRESH_SKELETON" = no ] || exit 2; FRESH_SKELETON=yes ;;
        --offline-upgrade) [ "$OFFLINE_UPGRADE" = no ] || exit 2; OFFLINE_UPGRADE=yes ;;
        *) echo "unknown option: $argument" >&2; exit 2 ;;
    esac
done

# R3 safety check. A fresh installation may create a missing file, but an
# upgrade must first use the read-only check and retain an identical copy.
policy_file="${DESTDIR:-}/etc/azazel/decoy/edge-redirect-policy.yaml"
policy_source="$HERE/decoy/edge-redirect-policy.yaml"
policy_stop() {
    echo "refusing to install: redirect policy check failed" >&2
    exit 2
}
check_policy() {
    for part in "${DESTDIR:-}/etc" "${DESTDIR:-}/etc/azazel" "${DESTDIR:-}/etc/azazel/decoy"; do
        [ ! -L "$part" ] || policy_stop
        if [ -e "$part" ]; then
            [ -d "$part" ] && [ -x "$part" ] || policy_stop
        fi
    done
    [ ! -L "$policy_source" ] && [ -f "$policy_source" ] && [ -s "$policy_source" ] || policy_stop
    [ ! -L "$policy_file" ] || policy_stop
    if [ -e "$policy_file" ]; then
        [ -f "$policy_file" ] && cmp -s -- "$policy_source" "$policy_file" || policy_stop
    elif [ "$1" = required ]; then
        policy_stop
    fi
}
if [ "$FRESH_SKELETON" = yes ]; then
    [ "$OFFLINE_UPGRADE:$CHECK_POLICY_ONLY:$WITH_ACCOUNTS:$WITH_SERVICE_MANAGER" = no:no:no:no ] || policy_stop
fi
if [ "$CHECK_POLICY_ONLY" = yes ]; then
    [ "$OFFLINE_UPGRADE" = no ] || policy_stop
    check_policy required
    echo "redirect policy bytes match"
    exit 0
fi
policy_mode=fresh
check_policy "$policy_mode"
if [ -f "$policy_file" ]; then
    policy_mode=required
fi

# DESTDIR redirects installed files; it does not redirect systemctl. Refuse
# before any host mutation unless the caller explicitly selects the staging
# mode. Account creation is controlled separately below because account and
# group tools likewise operate on the host even when files go to DESTDIR.
if [ -n "${DESTDIR:-}" ] && [ "$WITH_SERVICE_MANAGER" = yes ]; then
    echo "refusing to install: DESTDIR stages files but cannot stage systemd state." >&2
    echo "Pass --without-service-manager to avoid changing the host manager." >&2
    exit 2
fi

if [ "$WITH_ACCOUNTS" = yes ] && [ "$(id -u)" -ne 0 ]; then
    echo "refusing to install: accounts and directory ownership need root." >&2
    echo "Pass --without-accounts to install the files at their declared" >&2
    echo "modes without owners. The daemons will not have accounts to run" >&2
    echo "as, and this script will say so rather than reporting a" >&2
    echo "completed install." >&2
    exit 4
fi

if [ "$WITH_SERVICE_MANAGER" = yes ] && [ ! -d /run/systemd/system ]; then
    echo "refusing to install: systemd is not running on this host." >&2
    echo "Pass --without-service-manager to install the files and accounts" >&2
    echo "only. The units will not be masked or enabled, and this script" >&2
    echo "will say so rather than reporting a completed install." >&2
    exit 3
fi

# N29 unsigned rehearsal only. An absent policy is NOT evidence of a fresh
# installation. Only an empty/new prefix or explicit, verified directory skeleton may pass.
# Even matching upgrade attributes lack approval and exclusion evidence.
refuse_retired() {
    echo "refusing to install: this host still has a retired component installed" >&2
    echo "by an older build (Deception Lite, ADR-0012; Knowledge Context, ADR-0013;" >&2
    echo "remote inference, ADR-0014; local model path, ADR-0016):" >&2
    printf '  %s\n' $RETIRED >&2
    echo "Retire it first (docs/operations.md, \"Retiring a pre-first-light" >&2
    echo "Deception Lite install\", \"Retiring a pre-first-light Knowledge" >&2
    echo "Context install\", \"Retiring a pre-first-light remote inference" >&2
    echo "install\" and \"Retiring a pre-first-light local model path" >&2
    echo "install\"). Nothing was changed." >&2
    exit 1
}
refuse_existing() {
    # Diagnostic only. No result, including a clean scan, permits a write.
    if ! RETIRED=$(/usr/bin/python3 -ISB "$REPO_ROOT/tools/retired_residue_live.py" "$1"); then
        [ -z "$RETIRED" ] || refuse_retired
    fi
    policy_stop
}
[ -n "${DESTDIR:-}" ] || refuse_existing /
if [ "$OFFLINE_UPGRADE" = yes ]; then
    check_policy required
    /usr/bin/python3 -ISB - "$REPO_ROOT" "$DESTDIR" "$policy_source" <<'PY' || policy_stop
import sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]) / 'tools/r3-backup'))
from offline_policy_review import review_image
reason = review_image(Path(sys.argv[2]), Path(sys.argv[3]).read_bytes(), operation='offline-upgrade')
print('upgrade review:', reason, file=sys.stderr)
PY
    policy_stop
fi
# A populated staging root is never admitted. Preserve the more specific
# read-only diagnostic for retired components before returning the refusal.
entry_status=0
/usr/bin/python3 -ISB - "$DESTDIR" "$FRESH_SKELETON" <<'PY' || entry_status=$?
import os
import stat
import sys
from pathlib import Path
root = Path(sys.argv[1])
skeleton = sys.argv[2] == 'yes'


def verify(directory, children, device):
    info = directory.lstat()
    modes = (0o700,) if directory == root else (0o700, 0o750, 0o755)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) not in modes or info.st_dev != device
            or directory.is_mount() or set(os.listdir(directory)) != set(children)):
        sys.exit(2)
    for name, subtree in children.items():
        verify(directory / name, subtree, device)


try:
    if not root.is_absolute() or root == root.parent or root.parent.resolve(strict=True) != root.parent:
        sys.exit(2)
    try:
        root.lstat()
    except FileNotFoundError:
        sys.exit(2 if skeleton else 0)
    if root.name == '..':
        sys.exit(2)
    if skeleton:
        verify(root, {'etc': {}, 'usr': {'lib': {}}}, root.parent.stat().st_dev)
    elif root.is_symlink() or not root.is_dir():
        sys.exit(2)
    elif any(root.iterdir()):
        sys.exit(10)
except (OSError, RuntimeError):
    sys.exit(2)
PY
[ "$entry_status" != 10 ] || refuse_existing "$DESTDIR"
[ "$entry_status" = 0 ] || policy_stop

# The runtime floor, checked before anything is written. 3.11 is where
# `tomllib` enters the standard library, and `tomllib` is the canonical reader
# for the trust anchor a Knowledge Lite bundle is verified against (Nexus#67).
#
# An explicit refusal, not a fallback. A node that installed on 3.10 and then
# could not read a trust anchor would be a node that fails at the moment it is
# asked to verify something -- later, and with less of an explanation.
PYTHON="${PYTHON:-python3}"
if ! PYTHON=$(command -v "$PYTHON"); then
    echo "refusing to install: the selected Python interpreter was not found." >&2
    exit 1
fi
STAGING_PATH=/usr/sbin:/usr/bin:/sbin:/bin
# Installer helpers import modules from the verified source tree. Keep that
# tree unchanged even if installation stops before the service-manager stage.
python_fixed() {
    /usr/bin/env -i PATH="$STAGING_PATH" LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -B "$@"
}
python_stager() {
    if [ -n "${DESTDIR:-}" ]; then
        /usr/bin/env -i PATH="$STAGING_PATH" LANG=C.UTF-8 LC_ALL=C.UTF-8 \
            DESTDIR="$DESTDIR" "$PYTHON" -B "$@"
    else
        python_fixed "$@"
    fi
}
if ! python_fixed -IS -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
    echo "refusing to install: Azazel-Nexus requires Python 3.11 or newer." >&2
    echo "Found: $(python_fixed --version 2>&1)" >&2
    echo "3.11 is where tomllib enters the standard library, and tomllib is" >&2
    echo "what reads the trust anchor a Knowledge Lite bundle verifies" >&2
    echo "against. There is no fallback parser and no partial mode." >&2
    exit 1
fi

# Select a declared install profile before writing any files. This is a pure
# os-release/layout projection; it does not inspect HIL compatibility or
# operate the service manager. Unknown platforms are refused, and new physical
# targets are enabled only by adding a reviewed profile rather than a broad
# fallback.
PROFILE_FIELDS="$REPO_ROOT/tools/install_profile_fields.py"
if [ ! -f "$PROFILE_FIELDS" ]; then
    echo "refusing to install: install platform profile tool is missing." >&2
    exit 1
fi
profile_field() {
    set -- --field "$1"
    [ "$WITH_ACCOUNTS" = yes ] || set -- "$@" --without-accounts
    [ "$WITH_SERVICE_MANAGER" = yes ] || set -- "$@" --without-service-manager
    python_fixed -IS "$PROFILE_FIELDS" "$@"
}
if ! INSTALL_PROFILE_ID=$(profile_field profile_id); then
    echo "refusing to install: this host has no reviewed install profile." >&2
    exit 1
fi
# The CPU, read from this host and evaluated against the reviewed platform
# profiles (ADR-0003 R6), before anything is written. An unknown CPU, a dpkg
# userland of another architecture, a non-LP64 libc or another byte order is
# refused with its reason code, and so is a dpkg that cannot be read
# (DPKG_UNOBSERVED): every target is Debian. arm64 is *identified* as the
# lab-software-verification profile and installs exactly as before (the VM
# software rehearsals); that identification admits nothing, and no record,
# admission or hardware gate accepts it as the amd64 deployment baseline.
if ! PLATFORM=$(profile_field platform); then
    echo "refusing to install: this host's CPU is not in a reviewed platform profile." >&2
    exit 1
fi
PLATFORM_ARCHITECTURE=${PLATFORM%% *}
PLATFORM_PURPOSE=${PLATFORM#* }
echo "platform: $PLATFORM_ARCHITECTURE ($PLATFORM_PURPOSE)"
if [ "$PLATFORM_PURPOSE" != deployment-baseline ]; then
    echo "NOTE: $PLATFORM_ARCHITECTURE is a lab-software-verification platform, not the" \
        "deployment baseline. What this install runs is VM software-integration" \
        "evidence only, never hardware-gate evidence or a production admission."
fi
UNIT_DIR=$(profile_field unit_directory) || exit 1
PRESET_DIR=$(profile_field preset_directory) || exit 1
LIBEXEC=$(profile_field libexec_directory) || exit 1
SERVICE_MANAGER=$(profile_field service_manager) || exit 1
REQUIRED_TOOLS=$(profile_field required_tools) || exit 1
if [ "$SERVICE_MANAGER" != systemd ]; then
    echo "refusing to install: this profile has no supported service-manager adapter." >&2
    exit 1
fi
while IFS= read -r tool; do
    [ -n "$tool" ] || continue
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "refusing to install: reviewed profile requires missing tool $tool." >&2
        exit 1
    fi
done <<EOF
$REQUIRED_TOOLS
EOF

if [ "$WITH_GATEWAY" = yes ]; then
    MISSING_GATEWAY=$(profile_field missing_gateway_dependencies) || exit 1
    if [ -n "$MISSING_GATEWAY" ]; then
        echo "refusing gateway install: missing prerequisites from the Debian offline media:" >&2
        printf '%s\n' "$MISSING_GATEWAY" >&2
        exit 1
    fi
    # Only provision an offline image. A live upgrade must already be guarded.
    if [ -n "${DESTDIR:-}" ]; then
        python_fixed -I "$HERE/os_guard_image.py" "$DESTDIR"
    else
        python_fixed -I "$HERE/os_guard_image.py" --verify-live
    fi
fi

# Deception Lite (ADR-0012), the Knowledge Context broker, its observation
# service and the activation recheck (ADR-0013), the remote inference
# transport (ADR-0014), and the local model path -- the artifact fetcher and
# locald (ADR-0016) -- were removed (AGENTS.md). A host that ran an older
# build may still carry their units, wrappers, AppArmor profiles, accounts,
# groups, network namespace, directories or grant markers, and nothing in
# this build manages them any more. Refuse before anything is written, rather
# than leave them on the host outside the product's control. Detection only:
# nothing is stopped, removed or moved here, and audit evidence (the decoy's
# evidence and refusal logs, the broker's and the observation service's
# ledgers, the remote opt-in records, the fetcher's refusal records,
# locald's ledger, the explainer's generation results) is not residue (it is
# kept). The procedures are in docs/operations.md.
# Installing onto this host with its service manager also asks the running
# systemd and the kernel's nftables ruleset (--live): a unit can stay loaded
# or running, and a table can stay in the kernel, after its files are gone.
# Both must answer, completely, on every host: a running systemd and the nft
# tool (Debian package nftables) are preconditions of a live install.
RETIRED_ROOT=${DESTDIR:-/}
RETIRED_LIVE=
if [ -z "${DESTDIR:-}" ] && [ "$WITH_SERVICE_MANAGER" = yes ]; then
    RETIRED_LIVE=--live
fi
if ! RETIRED=$(python_fixed -IS "$REPO_ROOT/tools/retired_residue_live.py" $RETIRED_LIVE "$RETIRED_ROOT"); then
    refuse_retired
fi

# The commissioning mount must wait for the TPM unlock (ADR-0025): its
# x-systemd.device-timeout may not be below the longest unlock measured on
# this machine times two, or 300 s until three boots have been measured. A
# host with no fstab line for /etc/azazel/commissioning has nothing to check.
if ! MOUNT_TIMEOUT=$(python_fixed -IS "$REPO_ROOT/tools/commissioning_mount_timeout.py" check "$RETIRED_ROOT"); then
    echo "refusing to install: $MOUNT_TIMEOUT" >&2
    echo "Raise x-systemd.device-timeout= on the /etc/azazel/commissioning line of" >&2
    echo "/etc/fstab (and the crypttab timeout with it), see" >&2
    echo "docs/commissioning-storage-at-boot.md. Nothing was changed." >&2
    exit 1
fi

# A firmware or Secure Boot database update that fwupd applies at the next
# reboot changes PCR 7, and a commissioning volume bound to it then stays
# locked: the activation pass grants nothing until the owner re-enrols the
# TPM with the passphrase (the pilot, 2026-12-12). Warn only, on a live
# install: whether and when to apply the update is the owner's decision,
# and nothing here stops, disables or changes fwupd, crypttab or the TPM.
if [ -z "${DESTDIR:-}" ] && [ "$WITH_SERVICE_MANAGER" = yes ]; then
    if ! FIRMWARE=$(python_fixed -IS "$REPO_ROOT/tools/firmware_update_check.py" check /); then
        echo "warning: $FIRMWARE" >&2
        echo "The commissioning volume is bound to the TPM and fwupd reports an update" >&2
        echo "waiting for a reboot (or its history could not be read). Before rebooting," >&2
        echo "follow docs/operations.md, \"Firmware and Secure Boot updates on a TPM-bound" >&2
        echo "node\". The install continues; nothing was changed." >&2
    fi
fi

UNIT_DIR="${DESTDIR:-}$UNIT_DIR"
PRESET_DIR="${DESTDIR:-}$PRESET_DIR"
LIBEXEC="${DESTDIR:-}$LIBEXEC"

# The venv's ordinary console scripts live in its bin/ directory, while the
# packaged units use fixed paths under /usr/libexec/azazel. Generate those
# wrappers from the source/runtime declarations, and verify every import
# before changing accounts, Nexus state directories, or systemd state.
STAGER="$REPO_ROOT/tools/stage_runtime_entrypoints.py"
if [ ! -f "$STAGER" ]; then
    echo "refusing to install: runtime entrypoint staging tool is missing." >&2
    exit 1
fi
if ! python_stager -IS "$STAGER" --python "$PYTHON" \
    --platform-profile "$INSTALL_PROFILE_ID"; then
    echo "refusing to install: runtime entrypoints could not be staged." >&2
    exit 1
fi

# The unit files name these. An installer that enabled a unit whose ExecStart
# does not exist would "succeed" into a boot failure, which is later and on
# someone else's hardware.
for binary in az-activated az-commissiond az-observation-watch az-gateway-observation-watch az-auditd az-auditd-loop az-watchdog az-edge-intaked az-incident-explaind az-edge-probed az-mio-entryd az-mio-referenced az-knowledge-lited az-units-observe az-noc-observe az-ui az-opsd az-recommission-step az-decoy az-decoy-shape az-wan-suricata az-decoy-evidence az-mio-advised; do
    if [ ! -x "$LIBEXEC/$binary" ]; then
        echo "refusing to install: $LIBEXEC/$binary is missing." >&2
        echo "Install azazel-nexus and azazel-nexus-runtime into the stable" >&2
        echo "Python environment, then stage the fixed wrappers with" >&2
        echo "tools/stage_runtime_entrypoints.py under $LIBEXEC." >&2
        exit 1
    fi
done

# Non-login accounts with no shell and no home. Each daemon gets its own, so
# that a fault in one does not run with another's access.
if [ "$WITH_ACCOUNTS" = yes ]; then
    for account in azcommission azobserve azgatewaywatch azedgegateway azgatewaycapture azaudit azwatch azprobe azintake azexplain azedge azmioentry azmioref azknowledge aznoc azui azops azdecoyshape azlure azwanids azdecoyproof azmioadvice; do
        if ! getent passwd "$account" >/dev/null 2>&1; then
            # Each account's own group is relied on (azedge for the intake
            # socket, azknowledge for lite-trust), so it is made explicitly
            # rather than left to the distribution's USERGROUPS_ENAB default.
            if getent group "$account" >/dev/null 2>&1; then
                useradd --system --no-create-home --shell /usr/sbin/nologin --gid "$account" "$account"
            else
                useradd --system --no-create-home --shell /usr/sbin/nologin --user-group "$account"
            fi
        fi
    done
    if ! getent group azincident-read >/dev/null 2>&1; then
        groupadd --system azincident-read
    fi
    if ! getent group azknowledge-read >/dev/null 2>&1; then
        groupadd --system azknowledge-read
    fi
    # ADR-0030 Q3: the read-only group of the explainer's recent-incidents
    # copy for M.I.O. advice. Nobody is added; the advice unit carries it as
    # SupplementaryGroups.
    if ! getent group azincident-recent >/dev/null 2>&1; then
        groupadd --system azincident-recent
    fi
    # ADR-0029 D6 (Q12): the read-only group of the decoy's contacts file
    # for the intake. Nobody is added; the intake unit carries it as
    # SupplementaryGroups.
    if ! getent group azlure-intake >/dev/null 2>&1; then
        groupadd --system azlure-intake
    fi
    if ! getent group azmission-read >/dev/null 2>&1; then
        groupadd --system azmission-read
    fi
    # The explainer's own audit and M.I.O. entry listeners. Nobody is added
    # to them: the explainer unit carries them as SupplementaryGroups, so it
    # needs no azazel-operator membership to reach those two daemons. The
    # Knowledge Lite and commissioning units carry azaudit-submit the same
    # way, for their import and revocation records.
    if ! getent group azaudit-submit >/dev/null 2>&1; then
        groupadd --system azaudit-submit
    fi
    if ! getent group azmio-advise >/dev/null 2>&1; then
        groupadd --system azmio-advise
    fi
    if ! getent group azazel-operator >/dev/null 2>&1; then
        groupadd --system azazel-operator
    fi
else
    echo "ACCOUNT STAGE NOT EXECUTED: no account or group was created, and"
    echo "no directory was given an owner. The modes below are applied; the"
    echo "ownership the layout declares is not."
fi

# The staging check above imports the runtime as root, and root reads and
# executes whatever the modes say. The units run as service accounts. A venv
# built at umask 077 passes as root and fails every unit with 203/EXEC or an
# ImportError (#525), so repeat the check as one of them now that it exists.
# azui is in no supplementary group, and the venv and the wrappers are
# root-owned, so what azui can reach every daemon account can reach.
if [ "$WITH_ACCOUNTS" = yes ] && [ -z "${DESTDIR:-}" ]; then
    if ! python_fixed -IS "$STAGER" --python "$PYTHON" \
        --platform-profile "$INSTALL_PROFILE_ID" --verify-account azui; then
        echo "refusing to install: the service accounts cannot run the runtime." >&2
        echo "The Python environment behind $PYTHON and $LIBEXEC must be" >&2
        echo "readable (and its directories searchable) by accounts other than" >&2
        echo "root. An environment built under umask 077 is not: rebuild it" >&2
        echo "under umask 022 (docs/debian-live-install.md). No directory or" >&2
        echo "unit was installed; the accounts above were created." >&2
        exit 1
    fi
else
    echo "SERVICE ACCOUNT ACCESS NOT VERIFIED: without accounts on this host,"
    echo "or with DESTDIR, nothing checked that the units' accounts can execute"
    echo "the wrappers and import the runtime."
fi

# One declaration, two ways of applying it. The ownership is what needs root,
# so it is the part that varies; the mode never does.
make_dir() {  # mode group path
    if [ "$WITH_ACCOUNTS" = yes ]; then
        install -d -m "$1" -o root -g "$2" "${DESTDIR:-}$3"
    else
        install -d -m "$1" "${DESTDIR:-}$3"
    fi
}
make_owned_dir() {  # mode owner group path
    if [ "$WITH_ACCOUNTS" = yes ]; then
        install -d -m "$1" -o "$2" -g "$3" "${DESTDIR:-}$4"
    else
        install -d -m "$1" "${DESTDIR:-}$4"
    fi
}

make_dir 0755 root /etc/azazel
make_dir 0750 azcommission /etc/azazel/commissioning
make_dir 0700 root /etc/azazel/mio-profile
# Earlier releases left the raw-identity proposal copies here (#244). Remove
# only those two fixed ordinary files; the reviewed signature stays.
python_fixed -IS "$REPO_ROOT/tools/purge_mio_profile_copies.py" "${DESTDIR:-}/etc/azazel/mio-profile"
make_dir 0700 root /etc/azazel/bootstrap
make_dir 0700 root /etc/azazel/activation
make_dir 0755 root /etc/azazel/systemd
# Common parents allow traversal only. Operators get to each socket by group;
# daemon accounts write only their own service-owned leaf directory.
make_dir 0711 root /var/lib/azazel
make_owned_dir 0700 azedge root /var/lib/azazel/edge-core
make_owned_dir 0700 azedgegateway root /var/lib/azazel/edge-gateway
# The Edge-directed decoy (ADR-0029): its records (kept 30 days, removed by
# the decoy) and the WAN Suricata's alerts, which Edge reads (group azedge).
make_owned_dir 2750 azlure azlure /var/lib/azazel/decoy-records
# The decoy's SSH host key, generated by the decoy on its first start.
make_owned_dir 0700 azlure root /var/lib/azazel/decoy-state
make_owned_dir 2750 azwanids azedge /var/lib/azazel/wan-suricata
make_owned_dir 0755 azgatewaywatch azgatewaywatch /run/azazel-gateway-observation
make_owned_dir 2750 azgatewaywatch azedgegateway /run/azazel-gateway-observation/source
make_owned_dir 2755 azgatewaycapture azgatewaycapture /run/azazel-gateway-source-proof
make_dir 0711 root /var/lib/azazel/run
# Linux setgid-directory semantics make each service's socket inherit the
# operator GID while retaining the daemon's primary GID for SO_PEERCRED. The
# runtime verifies the resulting socket GID and refuses if the filesystem or
# host does not provide the declared behavior.
make_owned_dir 2710 azaudit azazel-operator /var/lib/azazel/run/audit
make_owned_dir 2710 azaudit azaudit-submit /var/lib/azazel/run/audit-submit
# auditd's capacity snapshot (#211): sizes and counts only, never records.
make_owned_dir 2750 azaudit azazel-operator /var/lib/azazel/run/audit-status
# Operator-readable snapshots (U2): codes and counts only, each written by
# the one daemon that owns the facts. Same pattern as audit-status.
make_owned_dir 2750 azknowledge azazel-operator /var/lib/azazel/run/knowledge-status
make_owned_dir 2750 azmioentry azazel-operator /var/lib/azazel/run/mio-status
make_owned_dir 2750 azprobe azazel-operator /var/lib/azazel/run/units-status
make_owned_dir 2750 aznoc azazel-operator /var/lib/azazel/run/noc-status
make_owned_dir 0755 azobserve azobserve /run/azazel-observation
make_owned_dir 2710 azcommission azazel-operator /var/lib/azazel/run/commission
make_owned_dir 2710 azwatch azazel-operator /var/lib/azazel/run/watchdog
# Not a socket leaf: the Edge probe's result, renamed into place inside it.
# Group-readable (not traversal-only) so `azazel-nexus status` can read it.
make_owned_dir 2750 azprobe azazel-operator /var/lib/azazel/run/edge-probe
# The read-only UI's copies (ADR-0007): each snapshot writer puts a
# byte-identical copy of its operator snapshot into its own leaf here, and the
# setgid group azui reads it. azui joins no group; nothing here is a socket.
make_dir 0711 root /var/lib/azazel/run/ui-read
make_owned_dir 2750 azaudit azui /var/lib/azazel/run/ui-read/audit
make_owned_dir 2750 azintake azui /var/lib/azazel/run/ui-read/edge-intake
make_owned_dir 2750 azexplain azui /var/lib/azazel/run/ui-read/incident-explain
make_owned_dir 2750 azknowledge azui /var/lib/azazel/run/ui-read/knowledge
make_owned_dir 2750 azmioentry azui /var/lib/azazel/run/ui-read/mio
make_owned_dir 2750 azprobe azui /var/lib/azazel/run/ui-read/units
make_owned_dir 2750 aznoc azui /var/lib/azazel/run/ui-read/noc
make_owned_dir 2750 azmioadvice azui /var/lib/azazel/run/ui-read/mio-advice
# The decoy's counts-only copy for the UI (ADR-0029 D6, owner decision 2026-12-13).
make_owned_dir 2750 azlure azui /var/lib/azazel/run/ui-read/decoy-records
# The decoy's contacts for the intake, without usernames (ADR-0029 D6, Q12, Q13).
make_owned_dir 2750 azlure azlure-intake /var/lib/azazel/run/decoy-handoff
# The read-only UI's login code (U5): azui writes it, the operator group reads
# it with `azazel-nexus ui-login`. azui itself is in no group but its own.
make_owned_dir 2750 azui azazel-operator /var/lib/azazel/run/ui-login
# The console's operations socket (ADR-0028): systemd creates it azops:azui
# 0660 here (azazel-opsd.socket). Only the azui group may traverse, so only
# az-ui reaches it; az-opsd also refuses every other peer uid.
make_dir 0710 azui /var/lib/azazel/run/ops
make_owned_dir 2750 azintake azincident-read /var/lib/azazel/edge-incidents
make_owned_dir 0700 azexplain root /var/lib/azazel/incident-explain
make_owned_dir 2750 azexplain azazel-operator /var/lib/azazel/run/incident-explain-status
make_owned_dir 0700 azintake root /var/lib/azazel/edge-intake
make_owned_dir 2710 azintake azedge /var/lib/azazel/run/edge-intake
make_owned_dir 2750 azintake azazel-operator /var/lib/azazel/run/edge-intake-status
make_dir 0711 root /var/lib/azazel/state
make_owned_dir 0700 azaudit root /var/lib/azazel/state/audit
make_owned_dir 0700 azaudit root /var/lib/azazel/state/auditd
make_owned_dir 0700 azcommission root /var/lib/azazel/state/commission
make_owned_dir 0700 azwatch root /var/lib/azazel/state/watchdog
# The operations ledger (ADR-0028 D5): az-opsd's hash chain, azops only.
make_owned_dir 0700 azops root /var/lib/azazel/state/ops
# The re-commissioning helper's results and payload copies for az-opsd
# (ADR-0031): root-written, group azops. Tmpfs; tmpfiles recreates it per boot.
make_dir 2750 azops /run/azazel-recommission
make_dir 0700 root /var/lib/azazel/state/bootstrap
make_dir 0700 root /var/lib/azazel/state/bootstrap-overlay
make_dir 0700 root /var/lib/azazel/generations
make_dir 0700 root /var/lib/azazel/bootstrap-generations
make_owned_dir 2750 azcommission azknowledge /var/lib/azazel/lite-trust
make_owned_dir 0700 azmioentry root /var/lib/azazel/state/mio
make_owned_dir 0700 azknowledge root /var/lib/azazel/state/knowledge
make_owned_dir 0700 azmioref root /var/lib/azazel/state/mio-reference
# M.I.O. advice (ADR-0030): its ledger, its operator-readable snapshot, and
# the root-owned directory for the model pin file. No pin file is installed:
# without one the advice unit uses no model (deny by default).
make_owned_dir 0700 azmioadvice root /var/lib/azazel/state/mio-advice
make_owned_dir 2750 azmioadvice azazel-operator /var/lib/azazel/run/mio-advice-status
make_owned_dir 2750 azexplain azincident-recent /var/lib/azazel/run/incident-recent-advice
make_dir 0755 root /etc/azazel/mio-advice
# The operator's M.I.O. settings (ADR-0028 D6 c): az-opsd writes, the advice
# unit reads through its own group. No file is installed: without one the
# pins apply as they are. The settings only narrow the pins.
make_owned_dir 2750 azops azmioadvice /var/lib/azazel/state/mio-settings
make_owned_dir 2710 azmioentry azazel-operator /var/lib/azazel/run/mio-entry
make_owned_dir 2710 azmioentry azmio-advise /var/lib/azazel/run/mio-advise
make_owned_dir 2710 azmioref azazel-operator /var/lib/azazel/run/mio-reference
make_owned_dir 2710 azknowledge azazel-operator /var/lib/azazel/run/knowledge
make_owned_dir 2710 azknowledge azknowledge-read /var/lib/azazel/run/knowledge-read
make_owned_dir 2750 azknowledge azazel-operator /var/lib/azazel/knowledge
make_dir 0700 root /var/lib/azazel/secrets

# No pack data is created on an unverified backing volume. DESTDIR is only a
# staging projection; production uses the same LUKS check as the pack CLI.
set --
[ "$WITH_ACCOUNTS" = yes ] || set -- --without-accounts
python_stager -IS "$REPO_ROOT/tools/provision_mission_read.py" "$@"

# The grantable units (ADR-0025); what the installer does with them is
# described where it enables and runtime-masks them, below.
GRANTABLE_UNITS="azazel-auditd-loop.service azazel-edge-core.service azazel-edge-gateway.service azazel-edge-probed.service azazel-incident-explaind.service azazel-edge-intaked.service azazel-mio-entryd.service azazel-mio-referenced.service azazel-knowledge-lited.service azazel-decoy-shape.service azazel-decoy.service azazel-wan-suricata.service azazel-decoy-evidence.service azazel-mio-advised.service"
# Which of them get a different unit file from this install. A unit this
# boot's pass already granted keeps running its old definition until it is
# restarted, which the message at the end names.
CHANGED_GRANTABLE=""
for unit in $GRANTABLE_UNITS; do
    if [ -f "$UNIT_DIR/$unit" ] && ! cmp -s "$HERE/systemd/$unit" "$UNIT_DIR/$unit"; then
        CHANGED_GRANTABLE="$CHANGED_GRANTABLE $unit"
    fi
done

install -d -m 0755 "$UNIT_DIR" "$PRESET_DIR"
install -m 0644 "$HERE"/systemd/azazel-activated.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-commissiond.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-auditd.service "$UNIT_DIR"
# The integrated loop's audit writer (ADR 0008): az-auditd again, granted by
# the ordinary pass. Masked below like every governed unit.
install -m 0644 "$HERE"/systemd/azazel-auditd-loop.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-watchdog.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-edge-core.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-edge-gateway.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-gateway-observation-watch.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-edge-gateway-source.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-edge-probed.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-edge-probe-preflight.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-observation-watch.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-incident-explaind.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-edge-intaked.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-mio-entryd.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-mio-referenced.service "$UNIT_DIR"
# M.I.O. advice (ADR-0030): governed, off unless the signed lease names it.
install -m 0644 "$HERE"/systemd/azazel-mio-advised.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-knowledge-lited.service "$UNIT_DIR"
# The Edge-directed decoy (ADR-0029): four governed services, off unless the
# signed lease names them, and the HTTP listener only the granted decoy
# pulls in. Edge's enforcing configuration for it is a file for Edge to
# read; this installer starts no Edge and asks Edge for nothing.
install -m 0644 "$HERE"/systemd/azazel-decoy-shape.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-decoy.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-decoy-http.socket "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-wan-suricata.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-decoy-evidence.service "$UNIT_DIR"
install -d -m 0755 "${DESTDIR:-}/etc/azazel/decoy"
check_policy "$policy_mode"
if [ ! -e "$policy_file" ]; then
    # Publish a new complete file only if the destination is still absent.
    (
        stage=$(mktemp "${policy_file}.XXXXXXXX") || exit 2
        trap 'rm -f -- "$stage"' EXIT
        install -m 0644 "$policy_source" "$stage"
        ln -T -- "$stage" "$policy_file" || policy_stop
    )
fi
check_policy required
# The operator observers (U2): a oneshot and its timer. Not governed, never
# masked, and not enabled here: an operator enables the timer. Nothing
# requires or binds to them, so stopping them stops nothing else.
install -m 0644 "$HERE"/systemd/azazel-units-observe.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-units-observe.timer "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-noc-observe.service "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-noc-observe.timer "$UNIT_DIR"
# The read-only operator UI (U5): its socket and service. Not governed, not
# masked and not enabled here (the preset says disable); an operator who wants
# it enables azazel-ui.socket itself (docs/operator-ui.md). Nothing requires it.
install -m 0644 "$HERE"/systemd/azazel-ui.socket "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-ui.service "$UNIT_DIR"
# The console's operations service (ADR-0028): its socket and service. Not
# governed, not masked and not enabled here (the preset says disable); an
# operator who wants the console's operations enables azazel-opsd.socket.
install -m 0644 "$HERE"/systemd/azazel-opsd.socket "$UNIT_DIR"
install -m 0644 "$HERE"/systemd/azazel-opsd.service "$UNIT_DIR"
# The polkit rule that lets azops restart exactly the fixed list of units
# (ops_contract.RESTARTABLE_UNITS) and refuses it every other unit action.
# Without polkitd running, systemd refuses every restart by azops: the
# console then says the restart was not accepted.
install -d -m 0755 "${DESTDIR:-}/usr/share/polkit-1/rules.d"
install -m 0644 "$HERE"/polkit-1/rules.d/50-azazel-opsd.rules "${DESTDIR:-}/usr/share/polkit-1/rules.d/50-azazel-opsd.rules"
# Console re-commissioning (ADR-0031, accepted 2026-12-12): the root helper
# template, started only by az-opsd (never enabled, no [Install]), and the
# rule that lets azops start exactly its fixed instances and reboot through
# login1. Ordered before 50-azazel-opsd.rules, which refuses azops every
# other unit action.
install -m 0644 "$HERE"/systemd/azazel-recommission@.service "$UNIT_DIR"
install -m 0644 "$HERE"/polkit-1/rules.d/49-azazel-recommission.rules "${DESTDIR:-}/usr/share/polkit-1/rules.d/49-azazel-recommission.rules"

# The operator console launcher and its desktop entry (ADR-0028 D7). Files
# only: no user's autostart or menu is changed, and nothing runs. An operator
# who wants the console to open logged in copies the entry into their own
# ~/.config/autostart and ~/.local/share/applications (docs/operator-ui.md).
install -d -m 0755 "${DESTDIR:-}/usr/share/azazel" "${DESTDIR:-}/usr/share/azazel/console"
install -m 0755 "$HERE"/console/azazel-nexus-console "${DESTDIR:-}/usr/share/azazel/console/azazel-nexus-console"
install -m 0644 "$HERE"/console/azazel-nexus-console.desktop "${DESTDIR:-}/usr/share/azazel/console/azazel-nexus-console.desktop"
install -m 0644 "$HERE"/console/azazel-nexus-console.png "${DESTDIR:-}/usr/share/azazel/console/azazel-nexus-console.png"
# The source commit the node runs, for the HG-05 probe's build identity
# (docs/core-reserve-measurement.md). `git archive` fills packaging/build-commit
# (export-subst in .gitattributes); AZAZEL_BUILD_COMMIT overrides it for a tree
# built another way. A tree that names no full commit removes an older stamp
# instead of leaving a wrong one, and the probe then refuses as documented.
BUILD_COMMIT=${AZAZEL_BUILD_COMMIT:-$(head -n 1 "$HERE/build-commit" 2>/dev/null || true)}
case ${#BUILD_COMMIT} in 40|64) ;; *) BUILD_COMMIT= ;; esac
case $BUILD_COMMIT in *[!0-9a-f]*) BUILD_COMMIT= ;; esac
if [ -n "$BUILD_COMMIT" ]; then
    printf '%s\n' "$BUILD_COMMIT" > "${DESTDIR:-}/usr/share/azazel/build-commit"
    chmod 0644 "${DESTDIR:-}/usr/share/azazel/build-commit"
else
    rm -f "${DESTDIR:-}/usr/share/azazel/build-commit"
    echo "build commit unknown: no /usr/share/azazel/build-commit; the HG-05 probe will refuse" >&2
fi
install -m 0644 "$HERE"/azazel-nexus.preset "$PRESET_DIR"/99-azazel-nexus.preset
# The access point's joining details (ADR-0028 D6 b): az-opsd reads the
# hostapd configuration through group azops. Only an existing root-owned
# regular file is changed, to root:azops 0640 -- one group may read it, and
# no other account than before. Nothing else under /etc/hostapd is touched.
# A configuration written later by another tool keeps its own mode and the
# console says it cannot read it (docs/operations.md).
HOSTAPD_CONF="${DESTDIR:-}/etc/hostapd/azazel-gateway.conf"
if [ "$WITH_ACCOUNTS" = yes ] && [ -f "$HOSTAPD_CONF" ] && [ ! -L "$HOSTAPD_CONF" ] \
    && [ "$(stat -c %u "$HOSTAPD_CONF")" = 0 ]; then
    chgrp azops "$HOSTAPD_CONF"
    chmod 0640 "$HOSTAPD_CONF"
fi
install -d -m 0755 "${DESTDIR:-}/usr/lib/tmpfiles.d"
install -m 0644 "$HERE"/tmpfiles.d/azazel-nexus-bootstrap.conf "${DESTDIR:-}/usr/lib/tmpfiles.d/azazel-nexus-bootstrap.conf"
if [ "$WITH_SERVICE_MANAGER" = no ]; then
    echo "SERVICE-MANAGER STAGE NOT EXECUTED: no unit was masked or enabled."
    echo "Files and accounts are installed. The node is not configured to"
    echo "start anything, and nothing here established that it would not."
    exit 0
fi

systemctl daemon-reload

# The governed units the controller never grants stay masked, not merely
# disabled: a disabled unit is one `systemctl start` away from running. The
# bootstrap path reads these links in /etc.
systemctl mask azazel-commissiond.service
systemctl mask azazel-auditd.service
systemctl mask azazel-watchdog.service

# The grantable units (ADR-0025). Each is enabled, so every boot queues its
# start job, and that job runs only if this boot's pass wrote its grant
# marker under /run (`ConditionPathExists=`) after `azazel-activated.service`
# (`Requires=`, `After=`). Their masks are runtime masks, which end with the
# boot: a persistent mask left by a withholding pass would give the next boot
# no start job, and the controller holds no authority to start one.
# An older build left persistent masks on them, which the controller (runtime
# masks only) cannot lift. They are removed here and named in a note the next
# pass records in the activation ledger. A link the operator placed by hand
# looks the same and is removed too; the message below says so.
unmasked=""
for unit in $GRANTABLE_UNITS; do
    link="/etc/systemd/system/$unit"
    if [ -L "$link" ] && [ "$(readlink "$link")" = /dev/null ]; then
        rm -f "$link"
        unmasked="$unmasked $unit"
    fi
done
if [ -n "$unmasked" ]; then
    note=/var/lib/azazel/state/install-unmask.json
    units_json=$(printf '"%s",' $unmasked)
    umask 077
    printf '{"schema":"azazel-install-unmask/v1","units":[%s]}\n' "${units_json%,}" > "$note.tmp"
    umask 022
    chown root:root "$note.tmp"
    chmod 0600 "$note.tmp"
    mv -f "$note.tmp" "$note"
    systemctl daemon-reload
    echo "Removed persistent masks an older build left on:$unmasked"
    echo "The next activation pass records them. If you had masked any of"
    echo "these yourself, mask it again with: systemctl mask --runtime <unit>"
fi
# Each unit leaves this loop enabled and in one of two states:
#
# - runtime-masked, if it was masked before (a first install, a re-run in a
#   boot whose pass withheld it, or a pass that has not run yet), or if it
#   has neither a mask nor this boot's grant. `systemctl enable` refuses a
#   masked unit, so the mask is lifted only for the enable and put back at
#   once: no start job is queued in between, because only the boot
#   transaction queues one.
# - left unmasked, if this boot's activation pass granted it: no runtime mask
#   and its grant marker in place. Masking it again would not stop it, but
#   every later restart of the running unit would fail until the next boot
#   (pilot 2026-12-12: all fourteen units masked while running). The
#   installer still grants nothing: it lifts no mask a pass did not lift,
#   writes no marker and starts or stops no unit.
#
# A marker is what the controller writes for a unit it granted
# (activation_markers.write_grant_markers): an empty root-owned regular file
# named after the unit in /run/azazel-activation/granted/, which every kernel
# boot clears. The pass summary beside it (`last-pass`) names the boot id;
# a marker is taken as this boot's grant only when that id is this boot's.
# Anything else -- a link, another owner, a non-empty file, no summary, a
# summary of another boot -- reads as no grant, and the unit is masked.
ACTIVATION_RUN=/run/azazel-activation
RUNTIME_UNIT_DIR=/run/systemd/system
BOOT_ID_FILE=/proc/sys/kernel/random/boot_id
MARKER_OWNER=0
granted_this_boot() {
    marker="$ACTIVATION_RUN/granted/$1"
    summary="$ACTIVATION_RUN/last-pass"
    for path in "$ACTIVATION_RUN" "$ACTIVATION_RUN/granted" "$marker" "$summary"; do
        [ ! -L "$path" ] || return 1
    done
    [ -n "$(find "$marker" -maxdepth 0 -type f -user "$MARKER_OWNER" -empty 2>/dev/null)" ] || return 1
    [ -n "$(find "$summary" -maxdepth 0 -type f -user "$MARKER_OWNER" 2>/dev/null)" ] || return 1
    boot_id=$(cat "$BOOT_ID_FILE" 2>/dev/null) || return 1
    [ -n "$boot_id" ] || return 1
    grep -qF "\"boot_id\":\"$boot_id\"" "$summary"
}
kept_granted=""
for unit in $GRANTABLE_UNITS; do
    if [ "$(readlink "$RUNTIME_UNIT_DIR/$unit" 2>/dev/null)" = /dev/null ]; then
        systemctl unmask --runtime "$unit"
        systemctl enable "$unit"
        systemctl mask --runtime "$unit"
    elif granted_this_boot "$unit"; then
        systemctl enable "$unit"
        kept_granted="$kept_granted $unit"
    else
        systemctl enable "$unit"
        systemctl mask --runtime "$unit"
    fi
done
if [ -n "$kept_granted" ]; then
    echo "Not masked again: this boot's activation pass granted them, and a mask"
    echo "would make their next restart fail:$kept_granted"
    stale=""
    for unit in $kept_granted; do
        case " $CHANGED_GRANTABLE " in
            *" $unit "*) stale="$stale $unit" ;;
        esac
    done
    if [ -n "$stale" ]; then
        echo "Their unit files changed with this install:$stale"
        echo "A running one keeps its old definition until it is restarted; the"
        echo "next boot's activation pass decides on the new one."
    fi
fi

# Resolve this fixed rule name through tmpfiles configuration precedence so
# administrator overrides are not bypassed. The vendor rule preserves existing
# mode/ownership and has no cleanup or helper publication/unmask operation.
# DESTDIR staging exits before this point and never invokes host tmpfiles.
systemd-tmpfiles --create azazel-nexus-bootstrap.conf

# Enabled, not started: the controller runs at the next boot, which is where
# revalidation belongs. Starting it here would activate against a generation
# that the operator has not yet promoted.
systemctl enable azazel-activated.service

# The Edge probe's boot preflight (#206 P5) is not governed and not masked:
# it runs the same fixed, read-only, AF_UNIX-only probe as azprobe before the
# controller, so the pass sees Edge health from this boot. It opens no
# network socket and can only narrow what a pass grants. Enabled, not started.
systemctl enable azazel-edge-probe-preflight.service

echo "Azazel-Nexus installed. Operational units are masked."
echo "The next boot records a fail-closed activation decision; no unit is"
echo "admitted until the required admission and health evidence is available."
