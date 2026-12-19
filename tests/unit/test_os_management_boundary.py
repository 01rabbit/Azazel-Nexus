import pytest

from tools.os_management_boundary import render


@pytest.mark.parametrize("wan", [
    (), None, "wan0", ["wan0"], ("lo",), ("br0",), ("wan0", "wan0"),
    (False,), ("a" * 16,), ("*",), ('a" accept',), ("wan0\n",), ("a/b",),
])
def test_invalid_inventory(wan):
    with pytest.raises(ValueError):
        render(wan=wan, protected=("br0",))


@pytest.mark.parametrize("protected", [(), ("lan0",), ("br0", "wan0"), ("lo",)])
def test_no_extra_exemptions(protected):
    with pytest.raises(ValueError):
        render(wan=("wan0",), protected=protected)


def test_dual_stack_local_only_hold_policy():
    policy = render(wan=("wan0",), protected=("br0",))
    assert policy == render(wan=("wan1", "wan2"), protected=("br0",))
    assert policy.splitlines() == [
        "table inet azazel_management_boundary {",
        "    chain local_tcp {",
        "        type filter hook input priority -20; policy accept;",
        '        iifname "lo" return',
        '        iifname "br0" return',
        "        meta l4proto tcp ct direction reply ct state established return",
        "        meta l4proto tcp counter drop",
        "    }",
        "}",
    ]
