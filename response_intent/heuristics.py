from __future__ import annotations

from collections import defaultdict
from urllib.parse import parse_qs, urlparse

from response_intent.models import Finding, ResponseRecord
from response_intent.utils import has_enumeration_parameter, path_keywords


def _path_family(url: str) -> str:
    parsed = urlparse(url)
    return parsed.path.rsplit("/", maxsplit=1)[0]


def suspicious_url_score(url: str) -> int:
    score = 0
    score += len(path_keywords(url))
    if has_enumeration_parameter(url):
        score += 2
    if any(token in url.lower() for token in ("/v1/", "/api/", "/internal/")):
        score += 1
    return score


def detect_enumeration_patterns(records: list[ResponseRecord]) -> list[Finding]:
    groups: dict[str, list[ResponseRecord]] = defaultdict(list)
    for record in records:
        groups[_path_family(str(record.url))].append(record)

    findings: list[Finding] = []
    for family, family_records in groups.items():
        if len(family_records) < 3:
            continue

        statuses = {record.status_code for record in family_records if record.status_code is not None}
        if len(statuses) < 2:
            continue

        flagged_urls = [str(record.url) for record in family_records if has_enumeration_parameter(str(record.url))]
        if not flagged_urls:
            continue

        findings.append(
            Finding(
                category="enumeration_pattern",
                severity="medium",
                title="Possible endpoint enumeration behavior",
                description=(
                    "Related endpoints with ID-like parameters returned inconsistent status codes, "
                    "which can indicate object enumeration behavior."
                ),
                urls=flagged_urls,
                evidence={
                    "path_family": family,
                    "status_codes": sorted(status for status in statuses if status is not None),
                },
            )
        )
    return findings