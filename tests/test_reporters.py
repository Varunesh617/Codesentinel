import tempfile
from pathlib import Path
from datetime import datetime

import pytest

from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.models.report import FileHotspot, Report, ReportSummary, SeverityDistribution
from codesentinel.reporters.html_reporter import HTMLReporter
from codesentinel.reporters.json_reporter import JSONReporter
from codesentinel.reporters.markdown_reporter import MarkdownReporter
from codesentinel.reporters.metrics_reporter import MetricsReporter


@pytest.fixture
def sample_report():
    sd = SeverityDistribution(critical=1, high=2, medium=3, low=0, informational=0)
    summary = ReportSummary(
        scan_id="test001",
        timestamp=datetime(2025, 1, 1, 12, 0, 0),
        duration_ms=1234,
        files_scanned=10,
        dirs_scanned=3,
        total_findings=6,
        severity_distribution=sd,
        languages={"python": 5, "javascript": 5},
        frameworks=["python"],
    )
    findings = [
        Finding(
            id="f1",
            title="SQL Injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file="app.py",
            line=42,
            description="SQL injection in query",
            evidence="cursor.execute(f'SELECT * FROM users WHERE id = {user_input}')",
            fix="Use parameterized queries",
            category=Category.SECURITY,
            cwe="CWE-89",
        ),
        Finding(
            id="f2",
            title="Hardcoded Secret",
            severity=Severity.HIGH,
            confidence=Confidence.CERTAIN,
            file="config.py",
            line=10,
            description="Hardcoded API key",
            evidence="API_KEY = 'sk-test123'",
            fix="Use env variable",
            category=Category.SECRETS,
        ),
    ]
    hotspots = [
        FileHotspot(file="app.py", finding_count=3, risk_score=12.0, top_severity="critical"),
        FileHotspot(file="config.py", finding_count=2, risk_score=8.0, top_severity="high"),
    ]
    deps = [
        {"name": "requests", "version": "2.25.1", "source": "requirements.txt", "vulnerable": False, "abandoned": False},
        {"name": "lodash", "version": "^4.17.20", "source": "package.json", "vulnerable": True, "abandoned": False, "vulnerability": "Prototype pollution"},
    ]
    return Report(summary=summary, findings=findings, file_hotspots=hotspots, dependencies=deps)


class TestJSONReporter:
    def test_generates_json(self, sample_report):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = JSONReporter(sample_report, Path(tmpdir))
            path = reporter.generate()
            assert path.exists()
            assert path.name == "findings.json"
            content = path.read_text()
            assert "SQL Injection" in content
            assert "test001" in content


class TestMarkdownReporter:
    def test_generates_markdown(self, sample_report):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = MarkdownReporter(sample_report, Path(tmpdir))
            path = reporter.generate()
            assert path.exists()
            assert path.name == "vulnerabilities.md"
            content = path.read_text()
            assert "# CodeSentinel Vulnerability Report" in content
            assert "SQL Injection" in content


class TestHTMLReporter:
    def test_generates_html(self, sample_report):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = HTMLReporter(sample_report, Path(tmpdir))
            path = reporter.generate()
            assert path.exists()
            assert path.name == "summary.html"
            content = path.read_text()
            assert "<html" in content
            assert "CodeSentinel" in content


class TestMetricsReporter:
    def test_generates_csv(self, sample_report):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = MetricsReporter(sample_report, Path(tmpdir))
            path = reporter.generate()
            assert path.exists()
            assert path.name == "metrics.csv"
            content = path.read_text()
            assert "files_scanned" in content
            assert "SQL Injection" in content
