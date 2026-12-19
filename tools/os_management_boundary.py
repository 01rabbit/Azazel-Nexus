"""Offline candidate for an OS-owned local input guard. No apply interface."""

import re


def render(*, wan: tuple[str, ...], protected: tuple[str, ...]) -> str:
    """Require an independently verified role inventory. Unknown ingress is denied."""
    for group in (wan, protected):
        if type(group) is not tuple or not group:
            raise ValueError("incomplete inventory")
        for name in group:
            if (type(name) is not str or name == "lo"
                    or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,14}", name)):
                raise ValueError("invalid interface")
    names = wan + protected
    if len(set(names)) != len(names) or "br0" in wan:
        raise ValueError("ambiguous inventory")
    # Only the signed local bridge may bypass the WAN guard. Do not exempt
    # physical member names, client addresses, marks or Edge-owned sets.
    if protected != ("br0",):
        raise ValueError("unsupported protected ingress")
    return """table inet azazel_management_boundary {
    chain local_tcp {
        type filter hook input priority -20; policy accept;
        iifname "lo" return
        iifname "br0" return
        meta l4proto tcp ct direction reply ct state established return
        meta l4proto tcp counter drop
    }
}
"""
