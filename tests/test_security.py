import tempfile
from pathlib import Path

import pytest

from unittest.mock import patch

from codesentinel.analyzers.security import (
    CommandInjectionDetector,
    DangerousSubprocessDetector,
    HardcodedSecretsDetector,
    MissingAuthDetector,
    OpenRedirectDetector,
    PathTraversalDetector,
    SQLInjectionDetector,
    SecurityAnalyzer,
    UnsafeDeserializationDetector,
    UnsafeEvalDetector,
    WeakCryptoDetector,
    XSSDetector,
)
from codesentinel.scanners.discovery import FileInfo


class TestSQLInjectionDetector:
    def test_detects_sql_injection(self):
        detector = SQLInjectionDetector()
        content = [
            'import sqlite3',
            'conn = sqlite3.connect("db.sqlite")',
            'cursor = conn.cursor()',
            'cursor.execute(f"SELECT * FROM users WHERE id = {user_input}")',
        ]
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1
        assert "SQL Injection" in findings[0].title


class TestCommandInjectionDetector:
    def test_detects_shell_true(self):
        detector = CommandInjectionDetector()
        content = [
            'import subprocess',
            'subprocess.call("ls -la", shell=True)',
        ]
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1


class TestUnsafeEvalDetector:
    def test_detects_eval(self):
        detector = UnsafeEvalDetector()
        content = ['eval(user_input)']
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1

    def test_detects_exec(self):
        detector = UnsafeEvalDetector()
        content = ['exec(some_code)']
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1


class TestPathTraversalDetector:
    def test_detects_path_traversal(self):
        detector = PathTraversalDetector()
        content = ['open(f"/path/{request}", "r")']
        findings = detector.analyze_file(content, "main.py")
        assert len(findings) >= 1


class TestHardcodedSecretsDetector:
    def test_detects_passwords(self):
        detector = HardcodedSecretsDetector()
        content = ['password = "supersecret123"']
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1

    def test_detects_api_keys(self):
        detector = HardcodedSecretsDetector()
        content = ['API_KEY = "sk-test1234567890abcdef"']
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1


class TestUnsafeDeserializationDetector:
    def test_detects_pickle(self):
        detector = UnsafeDeserializationDetector()
        content = ['data = pickle.loads(raw_data)']
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1


class TestWeakCryptoDetector:
    def test_detects_md5(self):
        detector = WeakCryptoDetector()
        content = ['hashlib.md5(data)']
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1


class TestXSSDetector:
    def test_detects_inner_html(self):
        detector = XSSDetector()
        content = ['element.innerHTML = userInput']
        findings = detector.analyze_file(content, "test.js")
        assert len(findings) >= 1


class TestDangerousSubprocessDetector:
    def test_detects_system_call(self):
        detector = DangerousSubprocessDetector()
        content = ['os.system("rm -rf /")']
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1


class TestOpenRedirectDetector:
    def test_detects_redirect(self):
        detector = OpenRedirectDetector()
        content = ['redirect(request.GET.get("next"))']
        findings = detector.analyze_file(content, "test.py")
        assert len(findings) >= 1


class TestSecurityAnalyzer:
    def test_analyze_python_file(self):
        analyzer = SecurityAnalyzer()
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write('import subprocess\nsubprocess.call("ls", shell=True)\n')
            f.write('password = "secret123"\n')
            temp_path = f.name

        try:
            fi = FileInfo(
                path=Path(temp_path),
                rel_path="app.py",
                extension=".py",
                size=Path(temp_path).stat().st_size,
                language="python",
            )
            findings = analyzer.analyze(fi)
            assert len(findings) >= 1
        finally:
            Path(temp_path).unlink(missing_ok=True)

    def test_init_loads_trained_detectors(self):
        class FakeDetector:
            name = "fake_detector"
            languages = {"python"}

            def analyze_file(self, content, file):
                from codesentinel.models.finding import Category, Finding, Severity
                return []

        with patch("codesentinel.utils.trained_loader.load_trained_detectors", return_value=[FakeDetector()]):
            analyzer = SecurityAnalyzer()
            assert len(analyzer.regex_detectors) == 12  # 11 built-in + 1 trained
            assert analyzer.regex_detectors[-1].name == "fake_detector"

    def test_skip_none_detectors(self):
        with patch("codesentinel.utils.trained_loader.load_trained_detectors", return_value=[None, None]):
            analyzer = SecurityAnalyzer()
            assert len(analyzer.regex_detectors) == 11  # only built-in

    def test_init_with_no_trained_detectors(self):
        with patch("codesentinel.utils.trained_loader.load_trained_detectors", return_value=[]):
            analyzer = SecurityAnalyzer()
            assert len(analyzer.regex_detectors) == 11  # only built-in

    def test_init_has_all_builtin_detectors(self):
        analyzer = SecurityAnalyzer()
        names = [d.name for d in analyzer.regex_detectors]
        assert "SQL Injection" in names
        assert "Command Injection" in names
        assert "Path Traversal" in names
        assert "Unsafe Eval/Exec Usage" in names
        assert "Unsafe Deserialization" in names
        assert "Cross-Site Scripting (XSS)" in names
        assert "Hardcoded Secrets" in names
        assert "Weak Cryptography" in names
        assert "Missing Authentication Check" in names
        assert "Dangerous Subprocess Usage" in names
        assert "Open Redirect" in names
