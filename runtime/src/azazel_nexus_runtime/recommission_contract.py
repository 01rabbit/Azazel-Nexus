"""What `az-opsd` and the re-commissioning helper agree on (ADR-0031, accepted).

`az-opsd` (account `azops`) writes one request and starts one instance of
`azazel-recommission@.service` through systemd's D-Bus; polkit lets `azops`
start exactly the instances named here and nothing else. The helper
(`recommission_helper`, root, the second and last entry of
`hardening.ROOT_UNITS`) takes its step only from the instance name, checks it
against `STEPS`, reads the request, runs the product's own commissioning,
activation and Knowledge Lite code for that one step, and writes one result
where `azops` can read it. Standard library only, and nothing here performs
anything.
"""

from __future__ import annotations

import re

__all__ = [
    "HELPER_EXECUTABLE",
    "HELPER_INSTANCE",
    "HELPER_TEMPLATE",
    "OUTPUT_DIRECTORY",
    "PAYLOAD_FILES",
    "REBOOT_TARGET",
    "REQUEST_FILE",
    "REQUEST_SCHEMA",
    "RESULT_CODES",
    "RESULT_SCHEMA",
    "STEPS",
    "helper_unit",
    "result_file",
]

#: The steps a helper instance may be, and nothing else. `abandon` puts the
#: commissioning that `draft` moved aside back (cancel before install).
STEPS = ("draft", "proposal", "activation", "install", "knowledge", "abandon")

HELPER_TEMPLATE = "azazel-recommission@.service"
HELPER_EXECUTABLE = "/usr/libexec/azazel/az-recommission-step"
HELPER_INSTANCE = re.compile(r"azazel-recommission@(" + "|".join(STEPS) + r")\.service")


def helper_unit(step: str) -> str:
    if step not in STEPS:
        raise ValueError("step")
    return f"azazel-recommission@{step}.service"


#: The reboot `az-opsd` may ask systemd for (ADR-0031 Q3): starting this
#: target, job mode `replace-irreversibly`, and no other unit.
REBOOT_TARGET = "reboot.target"

#: Written by `az-opsd` in its own state directory (`azops`, 0600) before it
#: starts an instance; read by the helper, which refuses anything outside the
#: shape below. It holds no secret: roles, a payload SHA-256, a signature.
REQUEST_FILE = "/var/lib/azazel/state/ops/recommission-request.json"
REQUEST_SCHEMA = "azazel-recommission-request/v1"

#: Tmpfs, `root:azops 0750` (tmpfiles): the helper's results and the payload
#: copies the operator downloads (ADR-0031 Q6). Gone at the next boot; the
#: originals stay in the encrypted commissioning directory or the
#: activation tooling's own place.
OUTPUT_DIRECTORY = "/run/azazel-recommission"
RESULT_SCHEMA = "azazel-recommission-result/v1"
#: purpose -> the payload copy's name in `OUTPUT_DIRECTORY`.
PAYLOAD_FILES = {
    "commissioning": "payload-commissioning.json",
    "commissioning-proposal": "payload-commissioning-proposal.json",
    "activation": "payload-activation.json",
}
#: What a result may say: done; the signature was refused by the product's
#: verifier (nothing changed); the step was refused for another reason
#: (nothing changed); or it failed part-way.
RESULT_CODES = ("done", "signature_refused", "refused", "failed")


def result_file(step: str) -> str:
    if step not in STEPS:
        raise ValueError("step")
    return f"{OUTPUT_DIRECTORY}/result-{step}.json"
