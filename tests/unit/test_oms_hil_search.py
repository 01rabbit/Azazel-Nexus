import pytest

from tools.oms_hil_search import summarize


def test_nearest_rank_and_citation_failures():
    row = dict(latency_ms="200.00", expected_digest="a"*64, returned_digest="a"*64,
               coverage="complete", truncated="no")
    series = [row | {"sample": str(i)} for i in range(20)]
    series[0].update(latency_ms="201", returned_digest="", coverage="unknown", truncated="yes")
    series[1].update(returned_digest="b"*64)
    report = summarize(series)
    assert report == dict(samples=20, p95_ms="200.00", within_200ms_target=True, missing_citations=1,
                          unexpected_citations=1, coverage_gaps=1, truncated=1)
    series[1]["latency_ms"] = "200.01"
    assert not summarize(series)["within_200ms_target"]
    for invalid in ([], [series[0], series[0]], [series[0] | {"latency_ms": "NaN"}],
                    [series[0] | {"expected_digest": "raw text"}]):
        with pytest.raises(ValueError):
            summarize(invalid)
