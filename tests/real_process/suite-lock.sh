#!/usr/bin/env bash
# Serialize commands that share a suite key and lock directory.
set -euo pipefail

if [[ $# -lt 2 || ! $1 =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]]; then
  echo "usage: suite-lock.sh SUITE COMMAND [ARG ...]" >&2
  exit 2
fi

suite=$1
shift
lock_dir=${NEXUS_SUITE_LOCK_DIR:-${XDG_RUNTIME_DIR:-${HOME}/.cache}/azazel-nexus/suite-locks}
(umask 077; mkdir -p -m 700 -- "$lock_dir")
exec flock --exclusive -- "$lock_dir/$suite.lock" "$@"
