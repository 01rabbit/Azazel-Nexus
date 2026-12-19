"""The fixed facts of the Edge-directed decoy (ADR-0029), stated once.

Edge alone decides each redirect (D2). This build ships the parts that
answer a redirect Edge has already made, and nothing that asks for one:

| Part | Unit | Account | Privilege |
| --- | --- | --- | --- |
| reply mark, policing and delay | `azazel-decoy-shape.service` | `azdecoyshape` | `CAP_NET_ADMIN` |
| decoy | `azazel-decoy.service` + two sockets | `azlure` | none, `PrivateNetwork=yes` |
| WAN Suricata | `azazel-wan-suricata.service` | `azwanids` | `CAP_NET_RAW`, `CAP_NET_ADMIN` |
| separation evidence | `azazel-decoy-evidence.service` | `azdecoyproof` | none |

No part runs as root (D4). The names avoid every name of the removed design
(ADR-0012) that the residue check still refuses: its units
(`azazel-decoyd`, `azazel-decoy-netd`, ...), its account `azdecoy`, its
namespace, its AppArmor profiles and its directories.

This module holds constants and pure functions only, so the hardening
declaration, the daemons, the residue check and the tests read the same
values.
"""

from __future__ import annotations

import json

__all__ = [
    "DECOY_UNIT", "SHAPE_UNIT", "SURICATA_UNIT", "EVIDENCE_UNIT",
    "SSH_SOCKET", "HTTP_SOCKET", "DECOY_UNITS", "DECOY_SOCKETS",
    "DECOY_ACCOUNT", "SHAPE_ACCOUNT", "SURICATA_ACCOUNT", "EVIDENCE_ACCOUNT",
    "DECOY_ACCOUNTS", "SSH_PORT", "HTTP_PORT", "DECOY_PORTS",
    "REDIRECT_PORTS", "NFT_FAMILY", "NFT_TABLE", "NFT_TABLE_COMMENT",
    "NFT_CHAINS", "REPLY_MARK", "DELAY_RATE", "DELAY_MS", "DELAY_JITTER_MS",
    "CONTACT_POLICE_BYTES_PER_SECOND", "RECORDS_DIRECTORY", "STATE_DIRECTORY", "HOST_KEY_NAME",
    "RECORD_RETENTION_DAYS", "UI_COPY_DIRECTORY", "INTAKE_DIRECTORY", "INTAKE_GROUP", "SHAPE_RUNTIME", "WAN_FILE", "EVIDENCE_RUNTIME",
    "EVIDENCE_FILE", "EVIDENCE_SCHEMA", "SURICATA_RUNTIME", "SURICATA_STATE",
    "WAN_RULE_SIDS", "table_listed", "is_own_table",
]

#: The governed services (D8: each is granted only when the signed lease
#: names it, like every other grantable unit).
DECOY_UNIT = "azazel-decoy.service"
SHAPE_UNIT = "azazel-decoy-shape.service"
SURICATA_UNIT = "azazel-wan-suricata.service"
EVIDENCE_UNIT = "azazel-decoy-evidence.service"
DECOY_UNITS = (SHAPE_UNIT, DECOY_UNIT, SURICATA_UNIT, EVIDENCE_UNIT)

#: systemd, not the decoy, listens on the redirect targets (D3).
SSH_SOCKET = "azazel-decoy-ssh.socket"
HTTP_SOCKET = "azazel-decoy-http.socket"
DECOY_SOCKETS = (SSH_SOCKET, HTTP_SOCKET)

DECOY_ACCOUNT = "azlure"
SHAPE_ACCOUNT = "azdecoyshape"
SURICATA_ACCOUNT = "azwanids"
EVIDENCE_ACCOUNT = "azdecoyproof"
DECOY_ACCOUNTS = (SHAPE_ACCOUNT, DECOY_ACCOUNT, SURICATA_ACCOUNT, EVIDENCE_ACCOUNT)

#: What ADR-0012 took out and ADR-0029 did not bring back. Two of these were
#: never a file or an account -- the exposure tier and its approval were terms
#: in the removed approval protocol -- so `retired_residue` has nothing to look
#: for on a host and nothing refused their return to the source. Declared here,
#: beside the live contract, so the guard over the retired vocabularies reads
#: them as data (`tests/unit/test_retired_vocabulary.py`).
#:
#: Exact membership, never a substring: `azdecoyshape` is a live account of
#: this contract and contains the retired `azdecoy`.
RETIRED_DECOY_NAMES = frozenset({
    "azdecoy",
    "exposure_tier",
    "azazel-decoy-nsd.service",
    "azazel-decoy-netd.service",
    "azazel-decoyd.service",
    "azazel-decoy-verify.service",
})

#: Alpha #653 holds SSH diversion. Retain both listeners in the isolation
#: inventory and direct-access guard until a separate lifecycle review.
SSH_PORT = 12222
HTTP_PORT = 18080
DECOY_PORTS = (SSH_PORT, HTTP_PORT)
REDIRECT_PORTS = {80: HTTP_PORT, 8080: HTTP_PORT}

#: The decoy's own table. The removed design used the same name; the residue
#: check tells them apart by this table's comment and its exact chains
#: (D7), never by the name alone.
NFT_FAMILY = "inet"
NFT_TABLE = "azazel_decoy"
NFT_TABLE_COMMENT = "azazel-nexus edge-directed decoy (ADR-0029)"
NFT_CHAINS = ("contact_police", "reply_mark")

#: Replies on redirected flows get this skb mark. Never the conntrack mark,
#: which Edge reserves.
REPLY_MARK = 0x2E

#: Owner Q3: the prototype's values.
DELAY_RATE = "64kbit"
DELAY_MS = 650
DELAY_JITTER_MS = 120
#: What an attacker may send to the decoy, per second, before it is dropped.
CONTACT_POLICE_BYTES_PER_SECOND = 8 * 1024

#: The decoy's records (D6). Owner Q4: kept 30 days, then removed by the
#: product (the decoy prunes its own segments).
RECORDS_DIRECTORY = "/var/lib/azazel/decoy-records"
RECORD_RETENTION_DAYS = 30
#: The UI's counts-only copy of the records, written by the decoy (ADR-0029
#: D6, owner decision 2026-12-13): `azlure:azui`, 2750. Optional, like every
#: UI leaf: a node upgraded without re-running install.sh still starts.
UI_COPY_DIRECTORY = "/var/lib/azazel/run/ui-read/decoy-records"
#: The intake's file of the decoy's contacts, without usernames (ADR-0029
#: D6, owner decisions Q12 and Q13, 2026-12-13): `azlure:azlure-intake`,
#: 2750. Optional, like the UI's copy. Only the intake unit carries the group.
INTAKE_DIRECTORY = "/var/lib/azazel/run/decoy-handoff"
INTAKE_GROUP = "azlure-intake"

#: The decoy's own state: the SSH host key it generates on first start
#: (owner decision 2026-12-12). `azlure` only, 0700; the key file is 0600.
STATE_DIRECTORY = "/var/lib/azazel/decoy-state"
HOST_KEY_NAME = "ssh_host_ecdsa_key"

#: What the shaping unit found and set up, for the other parts to read.
#: A `RuntimeDirectory`: systemd removes it when the unit stops.
SHAPE_RUNTIME = "/run/azazel-decoy-shape"
WAN_FILE = SHAPE_RUNTIME + "/wan.json"

#: Edge's decoy separation evidence (Edge refuses to redirect without a fresh
#: one). Removed with its unit, so a stopped check leaves no evidence.
EVIDENCE_RUNTIME = "/run/azazel-decoy-evidence"
EVIDENCE_FILE = EVIDENCE_RUNTIME + "/decoy-separation.json"
EVIDENCE_SCHEMA = "azazel-edge/decoy-separation/v1"

SURICATA_RUNTIME = "/run/azazel-wan-suricata"
SURICATA_STATE = "/var/lib/azazel/wan-suricata"

#: The WAN rules' signatures (scan then SSH, scan then web, SSH burst) and
#: the scanner mark that precedes two of them.
WAN_RULE_SIDS = (9100001, 9100002, 9100003)


def table_listed(nft_list_tables: str) -> bool:
    """Whether `nft list tables` output names `inet azazel_decoy`."""

    return any(line.split() == ["table", NFT_FAMILY, NFT_TABLE]
               for line in nft_list_tables.splitlines())


def is_own_table(nft_json: str) -> bool:
    """Whether `nft -j list table inet azazel_decoy` is this product's table.

    Exactly: the table carries `NFT_TABLE_COMMENT`, and its chains are
    exactly `NFT_CHAINS`. The removed design's table (forward, input, output
    and postrouting chains, no comment) is not, and neither is anything an
    operator made under the name. Unparseable output is not.
    """

    try:
        document = json.loads(nft_json)
    except (ValueError, RecursionError):
        return False
    if type(document) is not dict or type(document.get("nftables")) is not list:
        return False
    tables, chains = [], []
    for item in document["nftables"]:
        if type(item) is not dict or len(item) != 1:
            return False
        (kind, body), = item.items()
        if type(body) is not dict:
            return False
        if kind == "table":
            tables.append(body)
        elif kind == "chain":
            chains.append(body)
    if len(tables) != 1:
        return False
    table = tables[0]
    if (table.get("family") != NFT_FAMILY or table.get("name") != NFT_TABLE
            or table.get("comment") != NFT_TABLE_COMMENT):
        return False
    names = sorted(chain.get("name") for chain in chains
                   if chain.get("table") == NFT_TABLE and chain.get("family") == NFT_FAMILY)
    return len(names) == len(chains) and tuple(names) == NFT_CHAINS
