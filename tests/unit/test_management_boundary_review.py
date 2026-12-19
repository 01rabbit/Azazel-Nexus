from dataclasses import replace
from itertools import product

import pytest

from tools.management_boundary_review import Ingress, Sample, expected


@pytest.mark.parametrize("family", [4, 6])
def test_wan_management_and_listener_matrix(family):
    ports = (22, 8443, 2222, 12222, 18080, 80, 8080, 443)
    for old, new, owner in product(ports, ports, (False, True)):
        row = Sample(family, Ingress.WAN, True, old, new, old != new, owner)
        verdict = expected(row, (2222,))
        if old in (22, 8443, 2222, 12222, 18080) or new in (22, 8443, 2222, 12222):
            assert verdict == "require_block"
        elif new == 18080:
            assert verdict == ("require_independent_web_check"
                               if old in (80, 8080) and owner else "require_block")
        else:
            assert verdict == "require_block"
        assert expected(replace(row, local=False), (2222,)) == "outside_local_scope"


@pytest.mark.parametrize("family", [4, 6])
def test_preserve_protected_path_without_inferring_access(family):
    for port in (22, 8443, 2222):
        row = Sample(family, Ingress.PROTECTED, True, port, port, False)
        assert expected(row, (2222,)) == "require_pinned_session"
        for new in (port, 12222, 18080, 443):
            changed = replace(row, final_tcp=new, translated=True)
            assert expected(changed, (2222,)) == "management_interference"
    for port in (12222, 18080):
        assert expected(Sample(family, Ingress.PROTECTED, True, port, port, False)) == "require_block"


def test_unknown_input_or_ambiguous_role_cannot_be_web_candidate():
    row = Sample(4, Ingress.WAN, True, 80, 18080, True, True)
    for fields in (dict(family=4.0), dict(ingress="wan"), dict(local=1), dict(original_tcp=True),
                   dict(final_tcp=65536), dict(translated=False), dict(owned_web_lease=1)):
        assert expected(replace(row, **fields)) == "unverified"
    for ports in ((80,), (8080,), (18080,), (12222,)):
        assert expected(row, ports) == "inventory_conflict"
    for ports in (None, (False,), (0,), (65536,)):
        assert expected(row, ports) == "unverified"


@pytest.mark.parametrize("family", [4, 6])
def test_no_unmapped_direct_wan_listener_is_exempt(family):
    for port in range(1, 65536):
        assert expected(Sample(family, Ingress.WAN, True, port, port, False)) == "require_block"
