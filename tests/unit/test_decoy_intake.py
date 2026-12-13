"""The decoy's contacts reach the intake without usernames (ADR-0029 D6, Q12, Q13)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from azazel_nexus_runtime import edge_intaked as daemon

from azazel_nexus import decoy_intake
from azazel_nexus.audit import AuditLedger
from azazel_nexus.edge_intake import read_intake_status
from azazel_nexus.observation_status import ObservationState

NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc).timestamp()
SCHEMA = "azazel-nexus/decoy-record/v1"


def record(at, service="ssh", outcome="login_refused", **extra):
    return {"schema": SCHEMA, "at": at, "service": service, "port": 12222 if service == "ssh" else 18080,
            "outcome": outcome, "username": "root", "password_len": 9, **extra}


def segment(directory: Path, day: str, records):
    directory.mkdir(parents=True, exist_ok=True)
    with open(directory / f"{day}.jsonl", "a", encoding="ascii") as stream:
        for item in records:
            stream.write((item if isinstance(item, str) else json.dumps(item)) + "\n")


def test_the_file_carries_no_username_and_numbers_each_contact_by_its_line(tmp_path):
    d = tmp_path / "records"
    segment(d, "2026-12-13", [
        record("2026-12-13T09:00:00Z", attempts=[{"username": "admin", "password_len": 5},
                                                 {"username": "pi", "password_len": 11}],
               redirected_from_port=22),
        "torn",
        record("2026-12-13T10:00:00Z", service="http", outcome="closed", username=None, password_len=None)])
    body = decoy_intake.contacts_body(NOW, d)
    for word in (b"root", b"admin", b"pi\"", b"username", b"password_len\""):
        assert word not in body
    value = decoy_intake.read_contacts(body)
    assert [c["id"] for c in value["contacts"]] == ["2026-12-13:0", "2026-12-13:2"]
    first, second = value["contacts"]
    assert first["password_lens"] == [5, 11] and first["redirected"] is True
    assert second["password_lens"] == [] and second["redirected"] is False and second["service"] == "http"
    assert value["omitted"] == 0


def test_only_the_newest_contacts_are_kept_and_the_rest_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(decoy_intake, "MAX_CONTACTS", 3)
    d = tmp_path / "records"
    segment(d, "2026-12-13", [record(f"2026-12-13T10:00:0{i}Z") for i in range(5)])
    value = json.loads(decoy_intake.contacts_body(NOW, d))
    assert [c["id"] for c in value["contacts"]] == ["2026-12-13:2", "2026-12-13:3", "2026-12-13:4"]
    assert value["omitted"] == 2


@pytest.mark.parametrize("change", [
    lambda v: v["contacts"][0].update(username="root"),
    lambda v: v["contacts"][0].update(user="root"),
    lambda v: v["contacts"][0].update(password="x"),
    lambda v: v.update(login="root"),
    lambda v: v["contacts"][0].pop("outcome"),
    lambda v: v["contacts"][0].update(port=70000),
    lambda v: v["contacts"][0].update(service="telnet"),
    lambda v: v["contacts"][0].update(redirected=1),
    lambda v: v["contacts"][0].update(password_lens=[1] * 7),
    lambda v: v["contacts"][0].update(password_lens=[-1]),
    lambda v: v["contacts"][0].update(id="2026-12-13"),
    lambda v: v["contacts"].reverse(),
    lambda v: v.update(schema="azazel-nexus/decoy-handoff/v0"),
    lambda v: v.update(omitted=-1),
])
def test_the_reader_refuses_anything_outside_the_shape(tmp_path, change):
    d = tmp_path / "records"
    segment(d, "2026-12-13", [record("2026-12-13T10:00:00Z"), record("2026-12-13T10:00:01Z")])
    value = json.loads(decoy_intake.contacts_body(NOW, d))
    change(value)
    assert decoy_intake.read_contacts(json.dumps(value).encode()) is None


def test_the_reader_refuses_an_oversized_file():
    assert decoy_intake.read_contacts(b" " * (decoy_intake.MAX_BYTES + 1)) is None


def _ready():
    return ObservationState("ready", "unique_signed_observation_match", ready_epoch=(1, 2, 3, 4, 5))


def _server(tmp_path, leaf, clock):
    return daemon.IntakeServer(path=tmp_path / "unused.sock", state=tmp_path / "state",
                               status_path=tmp_path / "status.json", edge_uid=123, clock=clock,
                               observation_reader=_ready, decoy_contacts_path=leaf)


def _contacts(server):
    return [entry.event for path in sorted(server.decoy_ledger.directory.glob("????-??-??.jsonl"))
            for entry in AuditLedger(path, private=True, file_mode=0o640)
            if entry.event["event_type"].startswith("decoy.contact")]


def test_the_intake_records_each_contact_once_in_its_own_ledger(tmp_path):
    records, leaf = tmp_path / "records", tmp_path / "decoy-handoff" / "contacts.json"
    leaf.parent.mkdir()
    segment(records, "2026-12-13", [record("2026-12-13T10:00:00Z", redirected_from_port=22)])
    leaf.write_bytes(decoy_intake.contacts_body(NOW, records))
    server = _server(tmp_path, leaf, lambda: NOW)
    server._open_storage()
    server._decoy_poll()
    server._decoy_poll()
    events = _contacts(server)
    assert [e["contact"]["id"] for e in events] == ["2026-12-13:0"]
    assert events[0]["event_type"] == "decoy.contact" and "username" not in json.dumps(events)
    # Not in the incident ledger the explainer reads: no incident from it.
    assert not any(e.event["event_type"].startswith("decoy") for e in server.ledger.ledger)

    segment(records, "2026-12-13", [record("2026-12-13T10:01:00Z")])
    leaf.write_bytes(decoy_intake.contacts_body(NOW + 60, records))
    restarted = _server(tmp_path, leaf, lambda: NOW + 60)
    restarted._open_storage()
    restarted._decoy_poll()
    assert [e["contact"]["id"] for e in _contacts(restarted)] == ["2026-12-13:0", "2026-12-13:1"]
    status = read_intake_status(json.dumps(restarted.snapshot()).encode())
    assert status["decoy_contacts"] == {"recorded": 1, "last_contact_at": "2026-12-13T10:01:00Z"}


def test_a_gap_is_recorded_when_more_came_than_the_file_holds(tmp_path, monkeypatch):
    records, leaf = tmp_path / "records", tmp_path / "decoy-handoff" / "contacts.json"
    leaf.parent.mkdir()
    segment(records, "2026-12-13", [record("2026-12-13T10:00:00Z")])
    leaf.write_bytes(decoy_intake.contacts_body(NOW, records))
    server = _server(tmp_path, leaf, lambda: NOW)
    server._open_storage()
    server._decoy_poll()
    monkeypatch.setattr(decoy_intake, "MAX_CONTACTS", 2)
    segment(records, "2026-12-13", [record(f"2026-12-13T10:01:0{i}Z") for i in range(4)])
    leaf.write_bytes(decoy_intake.contacts_body(NOW, records))
    monkeypatch.setattr(decoy_intake, "MAX_CONTACTS", 512)
    server._decoy_poll()
    kinds = [(e["event_type"], e.get("contact", {}).get("id")) for e in _contacts(server)]
    assert kinds == [("decoy.contact", "2026-12-13:0"), ("decoy.contact.gap", None),
                     ("decoy.contact", "2026-12-13:3"), ("decoy.contact", "2026-12-13:4")]


def test_a_refused_file_is_counted_and_records_nothing(tmp_path):
    leaf = tmp_path / "decoy-handoff" / "contacts.json"
    leaf.parent.mkdir()
    leaf.write_bytes(json.dumps({"schema": decoy_intake.SCHEMA, "contacts": [{"username": "root"}]}).encode())
    server = _server(tmp_path, leaf, lambda: NOW)
    server._open_storage()
    server._decoy_poll()
    assert server.refused["decoy_contacts_refused"] == 1 and _contacts(server) == []
    assert read_intake_status(json.dumps(server.snapshot()).encode()) is not None


def test_no_decoy_file_is_not_a_refusal_and_no_path_reads_nothing(tmp_path):
    server = _server(tmp_path, tmp_path / "none" / "contacts.json", lambda: NOW)
    server._open_storage()
    server._decoy_poll()
    assert not server.refused
    plain = _server(tmp_path / "other", None, lambda: NOW)
    plain._open_storage()
    assert plain.decoy_ledger is None and "decoy_contacts" not in plain.snapshot()


def test_the_paths_and_group_match_the_decoys_contract_and_the_units():
    contract = pytest.importorskip("azazel_nexus_runtime.decoy_contract")
    from azazel_nexus_runtime.hardening import ALL_PROFILES

    from azazel_nexus.layout import LAYOUT

    assert decoy_intake.LEAF == contract.INTAKE_DIRECTORY and decoy_intake.GROUP == contract.INTAKE_GROUP
    spec = next(s for s in LAYOUT if s.path == decoy_intake.LEAF)
    assert (spec.mode, spec.owner, spec.group) == (0o2750, "azlure", "azlure-intake")
    writers = [p.unit for p in ALL_PROFILES if decoy_intake.LEAF in p.read_write_paths + p.optional_read_write_paths]
    assert writers == ["azazel-decoy.service"]
    readers = [p.unit for p in ALL_PROFILES if decoy_intake.GROUP in p.supplementary_groups]
    assert readers == ["azazel-edge-intaked.service"]
    installer = (Path(__file__).resolve().parents[2] / "packaging" / "install.sh").read_text()
    assert "groupadd --system azlure-intake" in installer
    assert "make_owned_dir 2750 azlure azlure-intake /var/lib/azazel/run/decoy-handoff" in installer


def test_the_leaf_is_not_the_removed_deception_lites_path(tmp_path):
    """The removed design's `run/decoy-intake` is residue the installer refuses."""
    from azazel_nexus_runtime import retired_residue

    assert decoy_intake.LEAF.lstrip("/") not in retired_residue.DECEPTION.paths
    (tmp_path / decoy_intake.LEAF.lstrip("/")).mkdir(parents=True)
    assert retired_residue.residue_of(retired_residue.DECEPTION, tmp_path) == ()


def test_the_decoy_ledger_opens_where_a_setgid_mkdir_is_refused(tmp_path, monkeypatch):
    """The unit has RestrictSUIDSGID=yes: a mkdir asking for S_ISGID fails with
    EPERM. The decoy's ledger must not ask for it (pilot, 2026-12-13, where
    intake reported decoy_ledger_failed until the directory existed)."""
    import stat

    real_mkdir = Path.mkdir

    def mkdir(self, mode=0o777, *args, **kwargs):
        if mode & stat.S_ISGID and self.name == daemon.DECOY_LEAF:
            raise PermissionError(1, "Operation not permitted")
        return real_mkdir(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", mkdir)
    leaf = tmp_path / "decoy-handoff" / "contacts.json"
    server = _server(tmp_path, leaf, lambda: NOW)
    server._open_storage()
    assert server.decoy_ledger is not None
    assert "decoy_ledger_failed" not in json.dumps(server.snapshot())
    assert not server.decoy_ledger.directory.stat().st_mode & stat.S_ISGID
