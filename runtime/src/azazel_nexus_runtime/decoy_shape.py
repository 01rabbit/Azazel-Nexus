"""`az-decoy-shape`: the decoy's table and the delay of its replies (ADR-0029 D5).

Runs as `azdecoyshape` with `CAP_NET_ADMIN` and nothing else, never root.
It sets up, holds and on stop removes exactly two things on the host:

- the nft table `inet azazel_decoy` (`decoy_contract.NFT_TABLE`), with two
  chains: `reply_mark` gives the decoy's replies on flows that were
  destination-NATed to a decoy port an skb mark (never the conntrack mark,
  which Edge reserves), and `contact_police` drops traffic to a decoy port
  that was not NATed there and polices what a redirected attacker sends;
- on the WAN egress, an htb root with a default class and one 64 kbit/s
  class carrying netem 650+-120 ms, to which only marked packets are
  filtered (owner Q3).

It decides nothing about any source: the policy is fixed, Edge alone
redirects (D2), and a flow Edge did not redirect is never marked. It
creates no interface, no namespace and no Edge table.

The WAN interface is the one the IPv4 default route leaves by, read from
`/proc/net/route`; its first IPv4 address is read with `ip`. Both go to
`decoy_contract.WAN_FILE` for the WAN Suricata and the evidence check.
Binding this to the commissioned upstream role instead is follow-up work
(docs/deception.md).

At boot the upstream may not have its lease yet. `no_default_route` and
`wan_has_no_ipv4` are retried for at most `DISCOVER_DEADLINE` seconds, inside
the unit's 30-second start budget, before the unit refuses; nothing is set
up on the host until the WAN is found, and every other refusal is at once.

Every command is a fixed absolute argv with a fixed environment, no shell,
bounded output and a deadline. A failure is a fixed label on stderr and a
non-zero exit before READY, so the decoy, which requires this unit, does
not start.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Sequence

from . import decoy_contract as contract

__all__ = [
    "NFT", "TC", "IP", "ShapeRefused", "Wan", "default_route_interface",
    "parse_ipv4", "nft_ruleset", "tc_setup_commands", "tc_teardown_commands",
    "root_qdisc_kind", "discover_waiting", "Held", "set_up", "tear_down", "main",
]

NFT = "/usr/sbin/nft"
TC = "/usr/sbin/tc"
IP = "/usr/sbin/ip"
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
_TIMEOUT = 15.0
_OUTPUT_LIMIT = 256 * 1024
_ROUTE_FILE = Path("/proc/net/route")
_INTERFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
#: A root qdisc the kernel or the distribution sets by default. Anything else
#: is someone's configuration, and this unit refuses rather than replace it.
_DEFAULT_ROOT_KINDS = frozenset({"noqueue", "pfifo_fast", "fq_codel", "fq", "mq", "cake"})
#: The default class carries everything that is not marked, at a rate no
#: WAN link here reaches, under fq_codel as before.
_DEFAULT_RATE = "10gbit"
#: How long a start waits for the WAN's default route and address. The unit's
#: TimeoutStartSec is 30 s; the set-up after discovery takes well under that.
DISCOVER_DEADLINE = 15.0
DISCOVER_INTERVAL = 0.5
#: Refusals that mean "the uplink is not configured yet", not "refuse".
_NOT_YET = frozenset({"no_default_route", "wan_has_no_ipv4"})


class ShapeRefused(Exception):
    """A fixed label; nothing read from the host is put in it."""


@dataclass(frozen=True)
class Wan:
    interface: str
    ipv4: str


Runner = Callable[[Sequence[str], Optional[str]], str]


def _run(argv: Sequence[str], stdin: Optional[str] = None) -> str:
    """The one call that starts a process here; fixed argv, no shell."""

    if not argv or argv[0] not in (NFT, TC, IP):
        raise ShapeRefused("command_refused")
    try:
        result = subprocess.run(
            list(argv), input=stdin, capture_output=True, text=True,
            timeout=_TIMEOUT, env=dict(_ENV), check=False)
    except (OSError, subprocess.SubprocessError):
        raise ShapeRefused("command_failed") from None
    if result.returncode != 0 or len(result.stdout) > _OUTPUT_LIMIT:
        raise ShapeRefused("command_failed")
    return result.stdout


def default_route_interface(route_text: str) -> str:
    """The interface of the IPv4 default route with the lowest metric."""

    best: Optional[tuple[int, str]] = None
    lines = route_text.splitlines()
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        name, destination, flags, metric, mask = (
            fields[0], fields[1], fields[3], fields[6], fields[7])
        try:
            up = int(flags, 16) & 0x1
            metric_value = int(metric)
        except ValueError:
            continue
        if destination != "00000000" or mask != "00000000" or not up:
            continue
        if best is None or metric_value < best[0]:
            best = (metric_value, name)
    if best is None:
        raise ShapeRefused("no_default_route")
    if not _INTERFACE.fullmatch(best[1]):
        raise ShapeRefused("interface_name_refused")
    return best[1]


def parse_ipv4(output: str) -> str:
    """The first address in `ip -4 -o addr show dev IF` output."""

    for line in output.splitlines():
        fields = line.split()
        if "inet" in fields:
            index = fields.index("inet") + 1
            if index < len(fields):
                address = fields[index].split("/", 1)[0]
                parts = address.split(".")
                if len(parts) == 4 and all(p.isdigit() and int(p) < 256 for p in parts):
                    return address
    raise ShapeRefused("wan_has_no_ipv4")


def nft_ruleset(interface: str) -> str:
    """The whole table, replaced in one transaction.

    The leading `table` then `delete table` lines make the load idempotent:
    an older copy of this table is dropped and the new one created
    atomically. The chain names and the comment are what the residue check
    reads to tell this table from the removed design's (D7).
    """

    if not _INTERFACE.fullmatch(interface):
        raise ShapeRefused("interface_name_refused")
    ports = ", ".join(str(port) for port in contract.GUARDED_PORTS)
    table = f"{contract.NFT_FAMILY} {contract.NFT_TABLE}"
    rate = contract.CONTACT_POLICE_BYTES_PER_SECOND // 1024
    return "\n".join((
        f"table {table}",
        f"delete table {table}",
        f"table {table} {{",
        f'  comment "{contract.NFT_TABLE_COMMENT}"',
        "  chain contact_police {",
        "    type filter hook input priority -10; policy accept;",
        f"    tcp dport {{ {ports} }} ct status & dnat != dnat drop",
        f'    iifname "{interface}" tcp dport {{ {ports} }} limit rate over {rate} kbytes/second drop',
        "  }",
        "  chain reply_mark {",
        "    type filter hook output priority 0; policy accept;",
        f'    oifname "{interface}" tcp sport {{ {ports} }} ct status dnat ct direction reply'
        f" meta mark set {contract.REPLY_MARK:#x}",
        "  }",
        "}",
        "",
    ))


def nft_delete() -> str:
    return f"delete table {contract.NFT_FAMILY} {contract.NFT_TABLE}\n"


def root_qdisc_kind(output: str) -> str:
    """The kind of the root qdisc in `tc qdisc show dev IF root` output."""

    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "qdisc" and "root" in fields:
            return fields[1]
    raise ShapeRefused("root_qdisc_unknown")


def tc_setup_commands(interface: str) -> tuple[tuple[str, ...], ...]:
    """The delay, built under a root this unit owns."""

    dev = ("dev", interface)
    return (
        (TC, "qdisc", "replace", *dev, "root", "handle", "1:", "htb", "default", "10"),
        (TC, "class", "replace", *dev, "parent", "1:", "classid", "1:10", "htb",
         "rate", _DEFAULT_RATE),
        (TC, "qdisc", "replace", *dev, "parent", "1:10", "handle", "10:", "fq_codel"),
        (TC, "class", "replace", *dev, "parent", "1:", "classid", "1:20", "htb",
         "rate", contract.DELAY_RATE, "ceil", contract.DELAY_RATE),
        (TC, "qdisc", "replace", *dev, "parent", "1:20", "handle", "20:", "netem",
         "delay", f"{contract.DELAY_MS}ms", f"{contract.DELAY_JITTER_MS}ms",
         "distribution", "normal"),
        (TC, "filter", "replace", *dev, "parent", "1:", "protocol", "ip", "prio", "1",
         "handle", f"{contract.REPLY_MARK:#x}", "fw", "flowid", "1:20"),
    )


def tc_teardown_commands(interface: str) -> tuple[tuple[str, ...], ...]:
    """Deleting the root removes the classes, the netem and the filter with it;
    the kernel puts its default root back."""

    return ((TC, "qdisc", "del", "dev", interface, "root"),)


def discover(run: Runner, route_text: str) -> Wan:
    interface = default_route_interface(route_text)
    address = parse_ipv4(run((IP, "-4", "-o", "addr", "show", "dev", interface), None))
    return Wan(interface, address)


def discover_waiting(run: Runner, route_file: Path, *,
                     deadline: float = DISCOVER_DEADLINE,
                     interval: float = DISCOVER_INTERVAL,
                     clock: Callable[[], float] = time.monotonic,
                     sleep: Callable[[float], None] = time.sleep) -> Wan:
    """`discover`, retried only while the WAN has no route or address yet."""

    started = clock()
    while True:
        try:
            return discover(run, route_file.read_text(encoding="ascii"))
        except ShapeRefused as error:
            if str(error) not in _NOT_YET or clock() - started >= deadline:
                raise
        sleep(interval)


@dataclass
class Held:
    """What this process put on the host, so that it removes only that."""

    wan: Optional[Wan] = None
    table: bool = False
    root: bool = False


def set_up(run: Runner, wan: Wan, held: Held) -> None:
    kind = root_qdisc_kind(run((TC, "qdisc", "show", "dev", wan.interface, "root"), None))
    if kind not in _DEFAULT_ROOT_KINDS:
        raise ShapeRefused("root_qdisc_not_default")
    # A table of this name that is not this product's (the removed design's
    # residue, or an operator's) is refused, never replaced or deleted.
    if contract.table_listed(run((NFT, "list", "tables"), None)):
        if not contract.is_own_table(run(
                (NFT, "-j", "list", "table", contract.NFT_FAMILY, contract.NFT_TABLE), None)):
            raise ShapeRefused("foreign_table")
    # One transaction: on failure nothing changed.
    run((NFT, "-f", "-"), nft_ruleset(wan.interface))
    held.table = True
    held.root = True
    for argv in tc_setup_commands(wan.interface):
        run(argv, None)


def tear_down(run: Runner, held: Held) -> list[str]:
    """Best effort, each step on its own, and only what this process set up;
    the labels of the steps that failed."""

    failed = []
    if held.table:
        try:
            run((NFT, "-f", "-"), nft_delete())
        except ShapeRefused:
            failed.append("nft_table")
    if held.root and held.wan is not None:
        for argv in tc_teardown_commands(held.wan.interface):
            try:
                run(argv, None)
            except ShapeRefused:
                failed.append("tc_root")
    return failed


def write_wan(wan: Wan, path: Path = Path(contract.WAN_FILE)) -> None:
    """Atomically, 0644: an interface name and an address, nothing secret."""

    payload = json.dumps({"interface": wan.interface, "ipv4": wan.ipv4,
                          "decoy_ports": list(contract.DECOY_PORTS)},
                         sort_keys=True, separators=(",", ":"))
    fd, temporary = tempfile.mkstemp(dir=str(path.parent), prefix=".wan.")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main(argv: Optional[list[str]] = None,
         *, run: Runner = _run, route_file: Path = _ROUTE_FILE,
         wan_file: Path = Path(contract.WAN_FILE),
         ready: Optional[Callable[[], None]] = None,
         wait: Optional[Callable[[], None]] = None,
         clock: Callable[[], float] = time.monotonic,
         sleep: Callable[[float], None] = time.sleep) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv:
        print("usage: az-decoy-shape", file=sys.stderr)
        return 2
    if ready is None:
        from .systemd_notify import notify_ready
        ready = notify_ready
    if wait is None:
        wait = _wait_for_stop
    held = Held()
    try:
        held.wan = discover_waiting(run, route_file, clock=clock, sleep=sleep)
        set_up(run, held.wan, held)
        write_wan(held.wan, wan_file)
    except (ShapeRefused, OSError, UnicodeDecodeError) as error:
        label = str(error) if isinstance(error, ShapeRefused) else "io_failed"
        print(f"az-decoy-shape: refused: {label}", file=sys.stderr)
        tear_down(run, held)
        return 1
    try:
        ready()
        wait()
    finally:
        failed = tear_down(run, held)
        if failed:
            print("az-decoy-shape: teardown incomplete: " + ",".join(failed), file=sys.stderr)
    return 0


def _wait_for_stop() -> None:
    received = []
    signal.signal(signal.SIGTERM, lambda *_: received.append(1))
    signal.signal(signal.SIGINT, lambda *_: received.append(1))
    while not received:
        signal.pause()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
