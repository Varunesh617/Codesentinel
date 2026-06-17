from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from codesentinel.models.finding import Finding, Severity


class SeverityDistribution(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0

    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low + self.informational

    def to_dict(self) -> dict:
        return {
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "informational": self.informational,
        }


class FileHotspot(BaseModel):
    file: str
    finding_count: int
    risk_score: float
    top_severity: str


class TrendData(BaseModel):
    scan_id: str
    timestamp: datetime
    total_findings: int
    severity_distribution: SeverityDistribution
    files_scanned: int


class ReportSummary(BaseModel):
    scan_id: str
    timestamp: datetime
    duration_ms: int
    files_scanned: int
    dirs_scanned: int
    total_findings: int
    severity_distribution: SeverityDistribution
    languages: dict[str, int]
    frameworks: list[str]


class Report(BaseModel):
    summary: ReportSummary
    findings: list[Finding]
    file_hotspots: list[FileHotspot] = Field(default_factory=list)
    dependencies: list[dict] = Field(default_factory=list)
    trends: list[TrendData] = Field(default_factory=list)
    config: dict = Field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "summary": self.summary.model_dump(mode="json"),
            "findings": [f.to_dict() for f in self.findings],
            "file_hotspots": [h.model_dump(mode="json") for h in self.file_hotspots],
            "dependencies": self.dependencies,
            "trends": [t.model_dump(mode="json") for t in self.trends],
        }
