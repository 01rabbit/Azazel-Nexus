"""`az-wan-suricata`: Suricata on the WAN, with the decoy loop's three rules.

Runs as `azwanids` with `CAP_NET_RAW` and `CAP_NET_ADMIN` (an `AF_PACKET`
ring on the WAN interface), never root (ADR-0029 D4). It renders a fixed
configuration and the rules below into its runtime directory, from the
interface and address the shaping unit found, then replaces itself with
`/usr/bin/suricata` (one fixed argv, no shell).

The rules (`WAN_RULES`) are the prototype's. `priority:2` makes EVE
severity 2, which Edge's ladder turns into a redirect to the decoy; Edge
alone decides that, applies it and lets it expire (D2). Nothing here
redirects, blocks or tells Edge anything: Suricata writes EVE alerts to
`decoy_contract.SURICATA_STATE`, which Edge reads.

- 9100002: a source that scanned the gateway (15 SYNs in 10 s, marked for
  15 minutes by the silent 9100010) then reaches 22;
- 9100003: the same, reaching 80 or 8080;
- 9100001: six new SSH connections from one source within 60 s.

The EVE file is rotated (one previous copy kept) at each start when it
exceeds `EVE_ROTATE_BYTES`; the unit bounds it with `LimitFSIZE`.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Callable, Optional

from . import decoy_contract as contract

__all__ = ["SURICATA", "WAN_RULES", "render_config", "argv_for", "main"]

SURICATA = "/usr/bin/suricata"
EVE_ROTATE_BYTES = 64 * 1024 * 1024
_INTERFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
_IPV4 = re.compile(r"(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}")

WAN_RULES = "\n".join((
    "# ADR-0029: what Edge should see on the WAN. priority:2 is EVE severity 2,",
    "# which Edge's ladder turns into a redirect to the decoy; Edge alone decides.",
    'alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"AZAZEL WAN port scan (mark)"; '
    "flow:stateless; flags:S,12; detection_filter:track by_src, count 15, seconds 10; "
    "xbits:set,az_scanner,track ip_src,expire 900; noalert; sid:9100010; rev:1;)",
    'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"AZAZEL WAN scanner reached ssh"; '
    "flow:stateless; flags:S,12; xbits:isset,az_scanner,track ip_src; "
    "threshold:type limit, track by_src, count 1, seconds 20; classtype:attempted-recon; "
    "priority:2; metadata:mitre_technique_id T1046; sid:9100002; rev:2;)",
    'alert tcp $EXTERNAL_NET any -> $HOME_NET [80,8080] (msg:"AZAZEL WAN scanner reached '
    'the web port"; flow:stateless; flags:S,12; xbits:isset,az_scanner,track ip_src; '
    "threshold:type limit, track by_src, count 1, seconds 20; classtype:attempted-recon; "
    "priority:2; metadata:mitre_technique_id T1046; sid:9100003; rev:1;)",
    'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"AZAZEL WAN SSH brute force"; '
    "flow:stateless; flags:S,12; threshold:type both, track by_src, count 6, seconds 60; "
    "classtype:attempted-admin; priority:2; metadata:mitre_technique_id T1110; "
    "sid:9100001; rev:1;)",
    "",
))


def render_config(interface: str, ipv4: str, runtime: str = contract.SURICATA_RUNTIME,
                  state: str = contract.SURICATA_STATE) -> str:
    """The whole configuration; only the interface and address vary."""

    if not _INTERFACE.fullmatch(interface) or not _IPV4.fullmatch(ipv4):
        raise ValueError("wan refused")
    return "\n".join((
        "%YAML 1.1",
        "---",
        "vars:",
        "  address-groups:",
        f'    HOME_NET: "[{ipv4}/32]"',
        '    EXTERNAL_NET: "!$HOME_NET"',
        "  port-groups:",
        '    SSH_PORTS: "22"',
        '    HTTP_PORTS: "80"',
        f"default-log-dir: {state}/",
        "classification-file: /etc/suricata/classification.config",
        "reference-config-file: /etc/suricata/reference.config",
        f"default-rule-path: {runtime}",
        "rule-files:",
        "  - wan.rules",
        "unix-command:",
        "  enabled: no",
        "outputs:",
        "  - eve-log:",
        "      enabled: yes",
        "      filetype: regular",
        "      filename: eve.json",
        "      filemode: 640",
        "      types:",
        "        - alert",
        "  - stats:",
        "      enabled: no",
        "af-packet:",
        f"  - interface: {interface}",
        "    cluster-id: 98",
        "    cluster-type: cluster_flow",
        "    defrag: yes",
        "    checksum-checks: no",
        "app-layer:",
        "  protocols:",
        "    ssh:",
        "      enabled: yes",
        "    http:",
        "      enabled: yes",
        "detect:",
        "  profile: low",
        "logging:",
        "  default-log-level: notice",
        "  outputs:",
        "    - console:",
        "        enabled: yes",
        "",
    ))


def argv_for(runtime: str = contract.SURICATA_RUNTIME) -> list[str]:
    return [SURICATA, "-c", f"{runtime}/suricata.yaml", "--af-packet"]


def _write(path: Path, text: str) -> None:
    fd, temporary = tempfile.mkstemp(dir=str(path.parent), prefix=".render.")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(text)
        os.chmod(temporary, 0o640)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def rotate_eve(state: Path, limit: int = EVE_ROTATE_BYTES) -> bool:
    eve = state / "eve.json"
    try:
        if eve.stat().st_size <= limit:
            return False
    except FileNotFoundError:
        return False
    os.replace(eve, state / "eve.json.1")
    return True


def prepare(wan_file: Path = Path(contract.WAN_FILE),
            runtime: Path = Path(contract.SURICATA_RUNTIME),
            state: Path = Path(contract.SURICATA_STATE)) -> list[str]:
    wan = json.loads(wan_file.read_text(encoding="ascii"))
    if type(wan) is not dict:
        raise ValueError("wan refused")
    config = render_config(wan.get("interface", ""), wan.get("ipv4", ""),
                           str(runtime), str(state))
    _write(runtime / "wan.rules", WAN_RULES)
    _write(runtime / "suricata.yaml", config)
    rotate_eve(state)
    return argv_for(str(runtime))


def main(argv: Optional[list[str]] = None,
         *, execute: Callable[[str, list[str]], None] = os.execv, **paths) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv:
        print("usage: az-wan-suricata", file=sys.stderr)
        return 2
    try:
        command = prepare(**paths)
    except (OSError, ValueError):
        print("az-wan-suricata: refused: wan or render", file=sys.stderr)
        return 1
    try:
        execute(command[0], command)
    except OSError:
        print("az-wan-suricata: refused: suricata not executable", file=sys.stderr)
        return 1
    return 0  # pragma: no cover - execv does not return


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
