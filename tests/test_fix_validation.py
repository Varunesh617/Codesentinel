import tempfile
from pathlib import Path

import pytest

from codesentinel.fix.validation import FixValidator
from codesentinel.models.finding import Category, Confidence, Finding, Severity


class TestFixValidator:
    @pytest.fixture
    def validator(self):
        return FixValidator()

    @pytest.fixture
    def finding(self):
        return Finding(
            title="SQL Injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file="test.py",
            line=2,
            description="test",
            evidence="cursor.execute(f'SELECT * FROM users WHERE id = {user_input}')",
            fix="use parameterized query",
            category=Category.SECURITY,
            cwe="CWE-89",
        )

    def test_validate_original_finding_gone(self, validator, finding):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("x = 1\ncursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n")
            tmp = f.name
        result = validator.validate(finding, "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))", Path(tmp))
        assert result.original_finding_gone is True
        assert result.valid is True
        Path(tmp).unlink()

    def test_validate_file_not_found(self, validator, finding):
        result = validator.validate(finding, "fix", Path("/nonexistent/test.py"))
        assert result.valid is False

    def test_detect_language(self, validator):
        assert validator._detect_language(Path("test.py")) == "python"
        assert validator._detect_language(Path("test.js")) == "javascript"
        assert validator._detect_language(Path("test.ts")) == "typescript"
        assert validator._detect_language(Path("test.go")) == "go"
        assert validator._detect_language(Path("test.java")) == "java"
        assert validator._detect_language(Path("test.rs")) == "rust"
        assert validator._detect_language(Path("test.xyz")) == "unknown"

    def test_apply_patch_single_line(self, validator):
        lines = ["a", "b", "c"]
        result = validator._apply_patch(lines, 2, "new_b")
        assert result == ["a", "new_b", "c"]

    def test_apply_patch_multi_line(self, validator):
        lines = ["a", "b", "c"]
        result = validator._apply_patch(lines, 2, "x\ny\nz")
        assert result == ["a", "x", "y", "z", "c"]

    def test_apply_patch_invalid_line(self, validator):
        lines = ["a"]
        result = validator._apply_patch(lines, 5, "x")
        assert result is None

    def test_validate_returns_new_findings(self, validator, finding):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("x = 1\ny = 2\n")
            tmp = f.name
        result = validator.validate(finding, "y = 2", Path(tmp))
        assert isinstance(result.new_findings, list)
        assert result.original_finding_gone is True
        Path(tmp).unlink()
