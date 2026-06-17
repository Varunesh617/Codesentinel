from __future__ import annotations

import uuid
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"

    def __lt__(self, other: Severity) -> bool:
        order = [self.INFO, self.LOW, self.MEDIUM, self.HIGH, self.CRITICAL]
        return order.index(self) < order.index(other)

    def __le__(self, other: Severity) -> bool:
        return self == other or self < other

    def __gt__(self, other: Severity) -> bool:
        order = [self.INFO, self.LOW, self.MEDIUM, self.HIGH, self.CRITICAL]
        return order.index(self) > order.index(other)

    def __ge__(self, other: Severity) -> bool:
        return self == other or self > other


class Confidence(str, Enum):
    CERTAIN = "certain"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    SPECULATIVE = "speculative"


class Category(str, Enum):
    SECURITY = "security"
    CODE_QUALITY = "code_quality"
    ARCHITECTURE = "architecture"
    DEPENDENCY = "dependency"
    SECRETS = "secrets"
    PERFORMANCE = "performance"
    BEST_PRACTICE = "best_practice"
    CLOUD = "cloud"


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    title: str
    severity: Severity
    confidence: Confidence
    file: str
    line: int = 0
    end_line: int = 0
    description: str
    evidence: str = ""
    fix: str = ""
    fix_code: str = ""
    fix_validated: bool = False
    category: Category
    cwe: str = ""
    code_snippet: str = ""
    impact: str = ""
    remediation_priority: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "file": self.file,
            "line": self.line,
            "end_line": self.end_line,
            "description": self.description,
            "evidence": self.evidence,
            "fix": self.fix,
            "fix_code": self.fix_code,
            "fix_validated": self.fix_validated,
            "category": self.category.value,
            "cwe": self.cwe,
            "code_snippet": self.code_snippet,
            "impact": self.impact,
            "remediation_priority": self.remediation_priority,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Finding:
        return cls(**data)

    @property
    def severity_score(self) -> int:
        scores = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return scores.get(self.severity, 0)

    @property
    def confidence_score(self) -> float:
        scores = {
            Confidence.CERTAIN: 1.0,
            Confidence.HIGH: 0.8,
            Confidence.MEDIUM: 0.5,
            Confidence.LOW: 0.3,
            Confidence.SPECULATIVE: 0.1,
        }
        return scores.get(self.confidence, 0.0)

    @property
    def risk_score(self) -> float:
        return round(self.severity_score * self.confidence_score, 2)
