from __future__ import annotations

from collections import Counter
from statistics import median
from urllib.parse import urlparse

from response_intent.comparators import pairwise_similarities, pairwise_size_ratios
from response_intent.heuristics import detect_enumeration_patterns, detect_parameter_variance, suspicious_url_score
from response_intent.models import AnalysisConfig, Finding, ResponseRecord, ResponseSummary, ScanReport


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
            confidence=0.8,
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
                confidence=0.6,
                title=f"Header variance detected: {header}",
                description="This header has multiple observed values across endpoints.",
                urls=[str(record.url) for record in records if header in record.headers],
                evidence={"header": header, "values": sorted(values)},
            )
        )
    return findings


def _size_findings(records: list[ResponseRecord], config: AnalysisConfig) -> list[Finding]:
    findings: list[Finding] = []
    for left, right, ratio in pairwise_size_ratios(records, max_pairs=config.max_pairwise_comparisons):
        if ratio < config.size_ratio_threshold:
            continue

        score = suspicious_url_score(str(left.url)) + suspicious_url_score(str(right.url))
        findings.append(
            Finding(
                category="size_anomaly",
                severity=_severity_from_score(score),
                confidence=min(0.95, 0.55 + (ratio / 10)),
                title="Large response size difference",
                description="Two responses differ in size significantly and may indicate divergent behavior.",
                urls=[str(left.url), str(right.url)],
                evidence={"left_size": left.size, "right_size": right.size, "ratio": round(ratio, 2)},
            )
        )
    return findings


def _similarity_findings(records: list[ResponseRecord], config: AnalysisConfig) -> list[Finding]:
    findings: list[Finding] = []
    for left, right, similarity in pairwise_similarities(records, max_pairs=config.max_pairwise_comparisons):
        if similarity >= config.similarity_threshold:
            continue

        score = suspicious_url_score(str(left.url)) + suspicious_url_score(str(right.url))
        findings.append(
            Finding(
                category="similarity_anomaly",
                severity=_severity_from_score(score),
                confidence=max(0.5, min(0.95, 1.0 - similarity)),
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
                confidence=0.95,
                title="Request failed",
                description="A URL could not be retrieved and should be validated manually.",
                urls=[str(record.url)],
                evidence={"error": record.error},
            )
        )
    return findings


def _timing_outlier_findings(records: list[ResponseRecord], config: AnalysisConfig) -> list[Finding]:
    valid = [record for record in records if not record.error and record.elapsed_ms is not None]
    if len(valid) < 3:
        return []

    elapsed_values = [record.elapsed_ms for record in valid if record.elapsed_ms is not None]
    if not elapsed_values:
        return []

    med = median(elapsed_values)
    threshold = med * config.timing_outlier_multiplier
    outliers = [record for record in valid if (record.elapsed_ms or 0.0) >= threshold]
    if not outliers:
        return []

    return [
        Finding(
            category="timing_outlier",
            severity="low",
            confidence=0.65,
            title="Response time outliers detected",
            description="Some endpoints are significantly slower than peer responses in this scan set.",
            urls=[str(record.url) for record in outliers[:10]],
            evidence={
                "median_elapsed_ms": round(med, 2),
                "threshold_elapsed_ms": round(threshold, 2),
                "max_elapsed_ms": round(max((record.elapsed_ms or 0.0) for record in outliers), 2),
                "outlier_count": len(outliers),
            },
        )
    ]


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    unique: dict[tuple[str, tuple[str, ...], str], Finding] = {}
    for finding in findings:
        key = (
            finding.category,
            tuple(sorted(set(finding.urls))),
            finding.title,
        )
        existing = unique.get(key)
        if existing is None or finding.confidence > existing.confidence:
            unique[key] = finding
    return list(unique.values())


def _response_summaries(records: list[ResponseRecord]) -> list[ResponseSummary]:
    summaries: list[ResponseSummary] = []
    for record in records:
        parsed = urlparse(str(record.url))
        summaries.append(
            ResponseSummary(
                url=str(record.url),
                host=parsed.netloc,
                status_code=record.status_code,
                size=record.size,
                elapsed_ms=record.elapsed_ms,
                error=record.error,
            )
        )
    return summaries


def analyze_responses(records: list[ResponseRecord], config: AnalysisConfig) -> ScanReport:
    findings: list[Finding] = []
    findings.extend(_request_error_findings(records))
    findings.extend(_status_code_findings(records))
    findings.extend(_header_findings(records))
    findings.extend(_size_findings(records, config))
    findings.extend(_similarity_findings(records, config))
    findings.extend(_timing_outlier_findings(records, config))
    findings.extend(detect_enumeration_patterns(records))
    findings.extend(detect_parameter_variance(records))
    findings = _deduplicate_findings(findings)

    severity_counts = Counter(finding.severity for finding in findings)
    summaries = _response_summaries(records)

    return ScanReport(
        urls_analyzed=len(records),
        responses_collected=sum(1 for record in records if not record.error),
        anomalies_count=len(findings),
        unique_hosts=len({summary.host for summary in summaries}),
        severity_counts={
            "high": severity_counts.get("high", 0),
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
        },
        findings=findings,
        responses=summaries,
    )
