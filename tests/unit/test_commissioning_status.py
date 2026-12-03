"""Published status distinguishes metadata from verified assignments."""

import pytest

from azazel_nexus import commissioning_status, observation_status, status_view, ui_model
from test_status_view import _view


@pytest.mark.parametrize(("names", "expected"), [
    ((), "absent"),
    (("commissioning.json",), "legacy"),
    (("commissioning-proposal.json",), "unverified"),
    (("commissioning.json", "commissioning-proposal.sig"), "unverified"),
])
def test_metadata_classification_never_reads_signed_or_legacy_bytes(tmp_path, monkeypatch, names, expected):
    monkeypatch.setattr(commissioning_status, "COMMISSIONING_DIR", tmp_path)
    monkeypatch.setattr(commissioning_status, "_protected_mount", lambda directory: True)
    for name in names:
        # Refuse to follow a retained symlink, even to discover its contents.
        (tmp_path / name).symlink_to(tmp_path / "unavailable")
    assert commissioning_status.retained_inputs_status() == expected


def test_unmounted_store_is_inaccessible_not_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(commissioning_status, "COMMISSIONING_DIR", tmp_path)
    assert commissioning_status.retained_inputs_status() == "inaccessible"


def test_fresh_authenticated_observation_does_not_invent_individual_assignments(tmp_path, monkeypatch):
    monkeypatch.setattr(observation_status, "observation_state", lambda route="passive": (
        observation_status.ObservationState("ready", "unique_signed_observation_match")
    ))
    view, _, _ = _view("edge-ready-lab-host", tmp_path, monkeypatch)
    sections = view["sections"]
    assert sections["enforcement"]["commissioning_record"] == "verified_observation"
    assert sections["enforcement"]["edge_baseline_ready"] is True
    assert sections["enforcement"]["enforcement_ready"] is False
    assert all(item["role"] is None and item["state"] == "role_not_verified"
               for item in sections["interfaces"]["items"])
    assert not any(action["command"] == "azazel-nexus commission"
                   for action in sections["next_actions"])
    model = ui_model.project(view, origin={"kind": "fixture"}, served_at="t")
    assert "interfaces" not in model["sections"]
    assert model["sections"]["enforcement"]["commissioning_record"] == "verified_observation"


def test_ui_reads_no_protected_commissioning_metadata(tmp_path, monkeypatch):
    from azazel_nexus import cli

    monkeypatch.setattr(status_view, "retained_inputs_status",
                        lambda: pytest.fail("UI inspected protected commissioning"))
    monkeypatch.setattr(observation_status, "observation_state", lambda route="passive": (
        observation_status.ObservationState("unavailable", "observation_watch_unavailable")
    ))
    report = cli._report(tmp_path, None)
    status = cli._status_view(report, reader="ui")
    assert status.view["sections"]["enforcement"]["commissioning_record"] == "not_read"


@pytest.mark.parametrize("read_status", ["absent", "inaccessible", "unverified", "legacy"])
def test_only_known_absence_suggests_initial_commissioning(tmp_path, monkeypatch, read_status):
    from azazel_nexus import cli, lab_host

    monkeypatch.setattr(status_view, "retained_inputs_status", lambda: read_status)
    monkeypatch.setattr(lab_host, "is_lab_host", lambda: False)
    monkeypatch.setattr(observation_status, "observation_state", lambda route="passive": (
        observation_status.ObservationState("unavailable", "observation_watch_unavailable")
    ))
    status = cli._status_view(cli._report(tmp_path, None))
    sections = status.view["sections"]
    assert sections["enforcement"]["commissioning_record"] == read_status
    suggested = any(action["command"] == "azazel-nexus commission" for action in sections["next_actions"])
    assert suggested == (read_status == "absent")
