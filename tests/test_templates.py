import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from codesentinel.fix.engine import FixEngine
from codesentinel.models.config import FixConfig
from codesentinel.models.finding import Category, Confidence, Finding, Severity


class TestExternalTemplates:
    @pytest.fixture
    def home_dir(self):
        with tempfile.TemporaryDirectory() as d:
            yield Path(d)

    @pytest.fixture
    def finding(self):
        return Finding(
            title="SQL Injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file="test.py",
            line=5,
            description="desc",
            evidence="bad code",
            fix="use params",
            category=Category.SECURITY,
            cwe="CWE-89",
        )

    def _template_path(self, home_dir: Path) -> Path:
        p = home_dir / ".config" / "codesentinel" / "templates"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _engine(self, home_dir):
        with patch.object(Path, "home", return_value=home_dir):
            return FixEngine(config=FixConfig(enabled=False))

    def test_loads_valid_template(self, home_dir):
        tpl = self._template_path(home_dir) / "my_fixes.py"
        tpl.write_text(
            "def fix_sql(finding, code_lines):\n"
            '    return "FIXED"\n'
            "\n"
            "OVERRIDES = {\n"
            '    "SQL Injection": fix_sql,\n'
            "}\n"
        )
        engine = self._engine(home_dir)
        assert engine.TEMPLATES["SQL Injection"] is not None

    def test_syntax_error_template_skipped(self, home_dir):
        tpl = self._template_path(home_dir) / "bad_syntax.py"
        tpl.write_text("def bad syntax!!!\nOVERRIDES = {}\n")
        engine = self._engine(home_dir)
        assert callable(engine.TEMPLATES["SQL Injection"])
        assert "fix_sql_injection" in str(engine.TEMPLATES["SQL Injection"])

    def test_non_dict_overrides_skipped(self, home_dir):
        tpl = self._template_path(home_dir) / "bad_overrides.py"
        tpl.write_text("OVERRIDES = 42\n")
        engine = self._engine(home_dir)

    def test_non_callable_entry_skipped(self, home_dir):
        tpl = self._template_path(home_dir) / "bad_fn.py"
        tpl.write_text(
            'OVERRIDES = {\n'
            '    "SQL Injection": "not a function",\n'
            '}\n'
        )
        engine = self._engine(home_dir)
        assert callable(engine.TEMPLATES["SQL Injection"])
        assert "fix_sql_injection" in str(engine.TEMPLATES["SQL Injection"])

    def test_wrong_signature_skipped(self, home_dir):
        tpl = self._template_path(home_dir) / "bad_sig.py"
        tpl.write_text(
            "def bad_fn(finding, code_lines, extra):\n"
            '    return "FIXED"\n'
            "\n"
            "OVERRIDES = {\n"
            '    "SQL Injection": bad_fn,\n'
            '}\n'
        )
        engine = self._engine(home_dir)
        assert callable(engine.TEMPLATES["SQL Injection"])
        assert "fix_sql_injection" in str(engine.TEMPLATES["SQL Injection"])

    def test_override_takes_priority(self, home_dir):
        tpl = self._template_path(home_dir) / "override.py"
        tpl.write_text(
            "def my_sql_fix(finding, code_lines):\n"
            '    return "OVERRIDDEN"\n'
            "\n"
            "OVERRIDES = {\n"
            '    "SQL Injection": my_sql_fix,\n'
            '}\n'
        )
        engine = self._engine(home_dir)
        result = engine.generate_fix(
            Finding(
                title="SQL Injection",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                file="test.py",
                line=5,
                description="desc",
                evidence="bad code",
                fix="use params",
                category=Category.SECURITY,
                cwe="CWE-89",
            ),
            Path("test.py"),
            ["bad code"],
        )
        assert result is not None
        assert result.fix_code == "OVERRIDDEN"

    def test_loads_multiple_template_files(self, home_dir):
        a = self._template_path(home_dir) / "a.py"
        a.write_text(
            "def fix_a(finding, code_lines):\n"
            '    return "A"\n'
            "\n"
            "OVERRIDES = {\n"
            '    "SQL Injection": fix_a,\n'
            '}\n'
        )
        b = self._template_path(home_dir) / "b.py"
        b.write_text(
            "def fix_b(finding, code_lines):\n"
            '    return "B"\n'
            "\n"
            "OVERRIDES = {\n"
            '    "Command Injection": fix_b,\n'
            '}\n'
        )
        engine = self._engine(home_dir)
        result_a = engine.generate_fix(
            Finding(
                title="SQL Injection",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                file="test.py",
                line=5,
                description="desc",
                evidence="bad code",
                fix="use params",
                category=Category.SECURITY,
                cwe="CWE-89",
            ),
            Path("test.py"),
            ["bad code"],
        )
        result_b = engine.generate_fix(
            Finding(
                title="Command Injection",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                file="test.py",
                line=5,
                description="desc",
                evidence="bad code",
                fix="use sanitize",
                category=Category.SECURITY,
                cwe="CWE-78",
            ),
            Path("test.py"),
            ["bad code"],
        )
        assert result_a.fix_code == "A"
        assert result_b.fix_code == "B"

    def test_non_python_files_ignored(self, home_dir):
        tpl = self._template_path(home_dir) / "readme.txt"
        tpl.write_text("not a python file\n")
        engine = self._engine(home_dir)

    def test_no_template_dir(self):
        with patch.object(Path, "home", return_value=Path(tempfile.mkdtemp())):
            engine = FixEngine(config=FixConfig(enabled=False))
