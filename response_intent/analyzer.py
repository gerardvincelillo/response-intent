from __future__ import annotations

from collections import Counter

from response_intent.comparators import pairwise_similarities, pairwise_size_ratios
from response_intent.heuristics import detect_enumeration_patterns, suspicious_url_score
from response_intent.models import AnalysisConfig, Finding, ResponseRecord, ScanReport


INTERESTING_HEADERS = {
    "content-type",
    "cache-control",
    "server",
    "x-powered-by",
    "content-security-policy",
}


def _severity_from_score(score: float) -> str:
    if score >= 4:
        return "high"
    if score >= 2:
        return "medium"
    return "low"


def _status_code_findings(records: list[ResponseRecord]) -> list[Finding]:
    statuses = {record.status_code for record in records if record.status_code is not None}
    if len(statuses) <= 1:
        return []
    return [
        Finding(
            category="status_inconsistency",
            severity="medium",
            title="Inconsistent status codes across scanned endpoints",
            description="Scanned URLs returned multiple status codes. Validate authorization and routing behavior.",
            urls=[str(record.url) for record in records if record.status_code is not None],
            evidence={"status_codes": sorted(status for status in statuses if status is not None)},
        )
    ]


def _header_findings(records: list[ResponseRecord]) -> list[Finding]:
    findings: list[Finding] = []
    header_values: dict[str, set[str]] = {header: set() for header in INTERESTING_HEADERS}

    for record in records:
        if record.error:
            continue
        for header in INTERESTING_HEADERS:
            value = record.headers.get(header)
            if value:
                header_values[header].add(value)

    for header, values in header_values.items():
        if len(values) <= 1:
            continue
        findings.append(
            Finding(
                category="header_inconsistency",
                severity="low",
                title=f"Header variance detected: {header}",
                description="This header has multiple observed values across endpoints.",
                urls=[str(record.url) for record in records if header in record.headers],
                evidence={"header": header, "values": sorted(values)},
            )
        )
    return findings


def _size_findings(records: list[ResponseRecord], config: AnalysisConfig) -> list[Finding]:
    findings: list[Finding] = []
    for left, right, ratio in pairwise_size_ratios(records):
        if ratio < config.size_ratio_threshold:
            continue

        score = suspicious_url_score(str(left.url)) + suspicious_url_score(str(right.url))
        findings.append(
            Finding(
                category="size_anomaly",
                severity=_severity_from_score(score),
                title="Large response size difference",
                description="Two responses differ in size significantly and may indicate divergent behavior.",
                urls=[str(left.url), str(right.url)],
                evidence={"left_size": left.size, "right_size": right.size, "ratio": round(ratio, 2)},
            )
        )
    return findings


def _similarity_findings(records: list[ResponseRecord], config: AnalysisConfig) -> list[Finding]:
    findings: list[Finding] = []
    for left, right, similarity in pairwise_similarities(records):
        if similarity >= config.similarity_threshold:
            continue

        score = suspicious_url_score(str(left.url)) + suspicious_url_score(str(right.url))
        findings.append(
            Finding(
                category="similarity_anomaly",
                severity=_severity_from_score(score),
                title="Low response body similarity",
                description="Response bodies are less similar than expected across scanned endpoints.",
                urls=[str(left.url), str(right.url)],
                evidence={"similarity": round(similarity, 4), "threshold": config.similarity_threshold},
            )
        )
    return findings


def _request_error_findings(records: list[ResponseRecord]) -> list[Finding]:
    findings: list[Finding] = []
    for record in records:
        if not record.error:
            continue
        findings.append(
            Finding(
                category="request_error",
                severity="low",
                title="Request failed",
                description="A URL could not be retrieved and should be validated manually.",
                urls=[str(record.url)],
                evidence={"error": record.error},
            )
        )
    return findings


def analyze_responses(records: list[ResponseRecord], config: AnalysisConfig) -> ScanReport:
    findings: list[Finding] = []
    findings.extend(_request_error_findings(records))
    findings.extend(_status_code_findings(records))
    findings.extend(_header_findings(records))
    findings.extend(_size_findings(records, config))
    findings.extend(_similarity_findings(records, config))
    findings.extend(detect_enumeration_patterns(records))

    severity_counts = Counter(finding.severity for finding in findings)

    return ScanReport(
        urls_analyzed=len(records),
        responses_collected=sum(1 for record in records if not record.error),
        anomalies_count=len(findings),
        severity_counts={
            "high": severity_counts.get("high", 0),
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
        },
        findings=findings,
    )