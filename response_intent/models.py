from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, Field, HttpUrl

Severity = Literal["low", "medium", "high"]


class ResponseRecord(BaseModel):
    url: HttpUrl
    status_code: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    size: int = 0
    elapsed_ms: float | None = None
    error: str | None = None


class Finding(BaseModel):
    category: str
    severity: Severity
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    title: str
    description: str
    urls: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)


class AnalysisConfig(BaseModel):
    similarity_threshold: float = 0.75
    size_ratio_threshold: float = 2.0


class ScanReport(BaseModel):
    urls_analyzed: int
    responses_collected: int
    anomalies_count: int
    severity_counts: dict[str, int]
    findings: list[Finding]


@dataclass(slots=True)
class ScanOptions:
    timeout: float
    threshold: float
