from response_intent.analyzer import analyze_responses
from response_intent.models import AnalysisConfig, ResponseRecord


def test_analyze_detects_status_and_similarity_anomaly():
    records = [
        ResponseRecord(
            url="https://example.com/api/user?id=1",
            status_code=200,
            headers={"content-type": "application/json", "server": "a"},
            body='{"user":"alice"}',
            size=20,
            elapsed_ms=20,
        ),
        ResponseRecord(
            url="https://example.com/api/user?id=2",
            status_code=404,
            headers={"content-type": "text/html", "server": "b"},
            body="not found",
            size=9,
            elapsed_ms=30,
        ),
        ResponseRecord(
            url="https://example.com/api/user?id=3",
            status_code=403,
            headers={"content-type": "text/plain", "server": "b"},
            body="denied",
            size=6,
            elapsed_ms=25,
        ),
    ]

    report = analyze_responses(records, config=AnalysisConfig(similarity_threshold=0.8, size_ratio_threshold=1.2))

    categories = {finding.category for finding in report.findings}
    assert "status_inconsistency" in categories
    assert "similarity_anomaly" in categories
    assert "enumeration_pattern" in categories
    assert "parameter_variance" in categories
    assert report.unique_hosts == 1
    assert len(report.responses) == 3


def test_analyze_detects_timing_outlier():
    records = [
        ResponseRecord(url="https://example.com/a?id=1", status_code=200, headers={}, body="ok", size=2, elapsed_ms=20),
        ResponseRecord(url="https://example.com/a?id=2", status_code=200, headers={}, body="ok", size=2, elapsed_ms=18),
        ResponseRecord(url="https://example.com/a?id=3", status_code=200, headers={}, body="ok", size=2, elapsed_ms=200),
    ]

    report = analyze_responses(records, config=AnalysisConfig(timing_outlier_multiplier=2.0))
    categories = {finding.category for finding in report.findings}
    assert "timing_outlier" in categories
