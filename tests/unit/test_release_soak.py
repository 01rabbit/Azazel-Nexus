import io
import json

import pytest

from tools import release_soak as soak


C = "a" * 40


def evidence():
    rows = []
    for i in range(3):
        start = i * 58000
        rows.append(dict(commit=C, boot=i, start=start, end=start + 57600,
                         runtime=57600, audit_start=i, audit_end=i + 1,
                         reason="start" if i == 0 else "renewal_reboot",
                         **dict.fromkeys(soak.CHECKS, True)))
    return dict(schema="nexus-r5-review/1", renewal=True, intervals=rows)


def run(record):
    return soak.main([C], io.BytesIO(json.dumps(record).encode()))


def test_only_documented_runtime_counts(capsys):
    record = evidence()
    assert run(record) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["documented_seconds"] == 172800
    assert result["review"] == "duration_met"
    record["intervals"][1]["runtime"] -= 1
    assert run(record) == 1
    assert json.loads(capsys.readouterr().out)["remaining_seconds"] == 1


def test_partial_and_missing_renewal():
    record = evidence()
    record["renewal"] = False
    assert run(record) == 1
    record["intervals"].pop()
    assert run(record) == 1
    record["renewal"] = True
    assert run(record) == 2


@pytest.mark.parametrize("check", soak.CHECKS)
def test_unverified_or_adverse_row_blocks_whole_claim(check):
    record = evidence()
    for value in (False, None, 1, "true"):
        record["intervals"][1][check] = value
        assert run(record) == 2
    del record["intervals"][1][check]
    assert run(record) == 2


@pytest.mark.parametrize("field,bad", [
    ("commit", "b" * 40), ("boot", 0), ("start", 57599), ("start", 57600),
    ("end", 58000), ("runtime", True), ("runtime", 57601), ("runtime", 0),
    ("runtime", 57599.5), ("audit_start", 0), ("audit_end", 0),
    ("reason", "restart"), ("extra", "unreviewed"),
])
def test_inconsistent_boundaries(field, bad):
    record = evidence()
    record["intervals"][1][field] = bad
    assert run(record) == 2


def test_schema_and_bounds(capsys):
    record = evidence()
    record["intervals"].append(record["intervals"][2])
    assert run(record) == 2
    for data in (b'{"schema":1,"schema":2}', b'x' * (soak.LIMIT + 1),
                 b"[" * 5000, b"private-marker", b"\\xff"):
        assert soak.main([C], io.BytesIO(data)) == 2
    assert "private-marker" not in capsys.readouterr().err
