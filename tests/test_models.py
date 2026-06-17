from pathlib import Path

import pytest

from codesentinel.models.config import Config, ScanConfig
from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.models.report import FileHotspot, Report, ReportSummary, SeverityDistribution


class TestFinding:
    def test_finding_defaults(self):
        f = Finding(
            title="Test",
            severity=Severity.HIGH,
            confidence=Confidence.CERTAIN,
            file="test.py",
            line=10,
            description="A test finding",
            category=Category.SECURITY,
        )
        assert f.id is not None
        assert len(f.id) == 8
        assert f.severity == Severity.HIGH
        assert f.confidence == Confidence.CERTAIN
        assert f.risk_score == 4.0

    def test_severity_ordering(self):
        assert Severity.CRITICAL > Severity.HIGH
        assert Severity.HIGH > Severity.MEDIUM
        assert Severity.MEDIUM > Severity.LOW
        assert Severity.LOW > Severity.INFO
        assert Severity.CRITICAL > Severity.INFO
        assert Severity.LOW < Severity.MEDIUM
        assert Severity.INFO < Severity.CRITICAL

    def test_severity_scores(self):
        assert Finding(title="t", severity=Severity.CRITICAL, confidence=Confidence.CERTAIN, file="f", line=1, description="d", category=Category.SECURITY).severity_score == 5
        assert Finding(title="t", severity=Severity.HIGH, confidence=Confidence.CERTAIN, file="f", line=1, description="d", category=Category.SECURITY).severity_score == 4
        assert Finding(title="t", severity=Severity.INFO, confidence=Confidence.CERTAIN, file="f", line=1, description="d", category=Category.SECURITY).severity_score == 1

    def test_confidence_scores(self):
        assert Finding(title="t", severity=Severity.HIGH, confidence=Confidence.CERTAIN, file="f", line=1, description="d", category=Category.SECURITY).confidence_score == 1.0
        assert Finding(title="t", severity=Severity.HIGH, confidence=Confidence.SPECULATIVE, file="f", line=1, description="d", category=Category.SECURITY).confidence_score == 0.1

    def test_to_dict(self):
        f = Finding(title="Test", severity=Severity.HIGH, confidence=Confidence.MEDIUM, file="test.py", line=5, description="desc", category=Category.SECURITY)
        d = f.to_dict()
        assert d["title"] == "Test"
        assert d["severity"] == "high"
        assert d["confidence"] == "medium"
        assert d["category"] == "security"

    def test_finding_risk_score(self):
        f = Finding(title="t", severity=Severity.CRITICAL, confidence=Confidence.HIGH, file="f", line=1, description="d", category=Category.SECURITY)
        assert f.risk_score == 5 * 0.8


class TestSeverityDistribution:
    def test_total(self):
        sd = SeverityDistribution(critical=2, high=3, medium=1, low=0, informational=5)
        assert sd.total() == 11

    def test_to_dict(self):
        sd = SeverityDistribution(critical=1, high=2, medium=3, low=4, informational=5)
        d = sd.to_dict()
        assert d["critical"] == 1
        assert d["informational"] == 5


class TestConfig:
    def test_config_defaults(self):
        c = Config()
        assert c.severity_threshold == "low"
        assert c.threads == 4
        assert c.incremental is False

    def test_scan_config(self):
        sc = ScanConfig(path=Path("/test"), severity="high", threads=8)
        assert sc.path == Path("/test")
        assert sc.severity == "high"
        assert sc.threads == 8
        assert sc.incremental is False
        assert sc.strict is False


class TestFileHotspot:
    def test_hotspot_creation(self):
        h = FileHotspot(file="test.py", finding_count=5, risk_score=12.5, top_severity="critical")
        assert h.file == "test.py"
        assert h.finding_count == 5
        assert h.risk_score == 12.5
        assert h.top_severity == "critical"
