import pytest

from tools.os_web_boundary import render_web


def render(management=(22, 8443), wan=("wan0",)):
    return render_web(wan=wan, protected=("br0",), management=management)


@pytest.mark.parametrize("ports", [
    None, [], (), (22,), (8443,), (22, 8443, True), (22, 8443, -1),
    (22, 8443, 65536), *((22, 8443, p) for p in (80, 8080, 12222, 18080)),
])
def test_no_listener_overlap(ports):
    with pytest.raises(ValueError):
        render(ports)


@pytest.mark.parametrize("wan", [(), ("br0",), ("lo",), ('bad"',), ("*",)])
def test_reuses_baseline_validation(wan):
    with pytest.raises(ValueError):
        render(wan=wan)


def test_guard_is_empty_and_independent():
    rules = render((22, 8443, 2222), ("wan1", "wan0"))
    assert rules.count("flags timeout") == rules.count("timeout 1s") == 2
    assert all(token not in rules for token in (
        "elements", "ct mark", "azazel_edge", "flush", "12222", "2222"))
    assert rules.count("return") == 5
    assert rules.endswith("        meta l4proto tcp counter drop\n    }\n}\n")
    assert rules.count("ct direction reply ct state established return") == 1
    for family, proto in ((4, "ip"), (6, "ip6")):
        addr = f"ipv{family}_addr"
        assert f"type ifname . {addr} . {addr} . inet_service . {addr}" in rules
        assert (
            'iifname { "wan0", "wan1" } meta l4proto tcp '
            'ct direction original ct state { new, established } ct status dnat '
            'ct original proto-dst { 80, 8080 } tcp dport 18080 '
            f'iifname . ct original {proto} saddr . ct original {proto} daddr . '
            f'ct original proto-dst . {proto} daddr @web{family} return'
        ) in rules
