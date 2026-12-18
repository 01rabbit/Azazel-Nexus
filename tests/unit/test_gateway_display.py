"""Public snapshots cannot prove a cause, withdrawal history or AP health."""
from azazel_nexus.status_view import _gateway_context


def test_ambiguous_gateway_snapshot():
    raw = dict(status="commissioning_required", available=False,
               reason_code="observation_identity_changed", detail="private")
    hint = _gateway_context(raw)
    assert "possible" in hint and "Do not change roles" in hint
    assert "unverified" in hint and "private" not in hint
    assert not _gateway_context(dict(raw, available=True))
    assert not _gateway_context(dict(raw, reason_code="observation_not_commissioned"))


def test_ready_is_not_ap_health():
    assert "does not verify" in _gateway_context(dict(
        status="ready", available=True, reason_code="unique_signed_observation_match"))
    assert "cannot be confirmed" in _gateway_context(dict(
        status="unavailable", available=False, reason_code="observation_watch_unavailable"))
    assert not _gateway_context({})
