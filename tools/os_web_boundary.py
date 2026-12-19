"""Offline OS guard with empty Web lease sets. No rule or lease writer."""

from tools.os_management_boundary import render as hold


def render_web(*, wan: tuple[str, ...], protected: tuple[str, ...],
               management: tuple[int, ...]) -> str:
    """A caller must supply a verified, complete TCP management inventory."""
    policy = hold(wan=wan, protected=protected)
    if (type(management) is not tuple
            or not all(type(p) is int and 1 <= p <= 65535 for p in management)
            or not {22, 8443}.issubset(management)
            or set(management).intersection({80, 8080, 12222, 18080})):
        raise ValueError("incomplete or conflicting listener inventory")
    definitions = []
    checks = []
    interfaces = ", ".join(f'"{name}"' for name in sorted(wan))
    for family, proto in ((4, "ip"), (6, "ip6")):
        addr = f"ipv{family}_addr"
        definitions.append(
            f"    set web{family} {{\n"
            f"        type ifname . {addr} . {addr} . inet_service . {addr}\n"
            "        flags timeout\n"
            "        timeout 1s\n"
            "        size 4096\n"
            "    }\n"
        )
        # No bypass via native listener, DNAT alone, packet marks, established
        # original direction or an exception for the opposite address family.
        checks.append(
            f"        iifname {{ {interfaces} }} meta l4proto tcp "
            "ct direction original ct state { new, established } ct status dnat "
            "ct original proto-dst { 80, 8080 } tcp dport 18080 "
            f"iifname . ct original {proto} saddr . ct original {proto} daddr . "
            f"ct original proto-dst . {proto} daddr @web{family} return\n"
        )
    chain = "    chain local_tcp {"
    deny = "        meta l4proto tcp counter drop"
    if policy.count(chain) != 1 or policy.count(deny) != 1:
        raise ValueError("unexpected baseline")
    return policy.replace(chain, "".join(definitions) + chain).replace(
        deny, "".join(checks) + deny)
