import tempfile
from pathlib import Path

import pytest

from codesentinel.analyzers.taint import TaintTracker
from codesentinel.scanners.discovery import FileInfo


class TestTaintTracker:
    def test_analyze_empty_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("")
            tmp = f.name
        fi = FileInfo(path=Path(tmp), rel_path="app.py", extension=".py", size=0, language="python")
        tracker = TaintTracker()
        findings = tracker.analyze(fi)
        assert findings == []
        Path(tmp).unlink()

    def test_analyze_no_taint_unrelated_code(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("x = 1\ny = 2\nprint(x + y)\n")
            tmp = f.name
        fi = FileInfo(path=Path(tmp), rel_path="app.py", extension=".py", size=0, language="python")
        tracker = TaintTracker()
        findings = tracker.analyze(fi)
        assert findings == []
        Path(tmp).unlink()

    def test_regex_taint_sql_injection_detected(self):
        content = """
import sqlite3
user_input = request.GET.get("id")
conn = sqlite3.connect("db.sqlite")
cursor = conn.cursor()
cursor.execute(f"SELECT * FROM users WHERE id = {user_input}")
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(content)
            tmp = f.name
        fi = FileInfo(path=Path(tmp), rel_path="app.py", extension=".py", size=0, language="python")
        tracker = TaintTracker()
        findings = tracker.analyze(fi)
        titles = [f.title for f in findings]
        assert "SQL Injection" in titles
        Path(tmp).unlink()

    def test_regex_taint_command_injection_detected(self):
        content = """
import subprocess
user_input = request.GET.get("cmd")
subprocess.call(user_input, shell=True)
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(content)
            tmp = f.name
        fi = FileInfo(path=Path(tmp), rel_path="app.py", extension=".py", size=0, language="python")
        tracker = TaintTracker()
        findings = tracker.analyze(fi)
        assert len(findings) >= 1
        Path(tmp).unlink()

    def test_regex_taint_propagates_through_assignments(self):
        content = """
import subprocess
user_input = request.GET.get("cmd")
intermediate = user_input
subprocess.call(intermediate, shell=True)
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(content)
            tmp = f.name
        fi = FileInfo(path=Path(tmp), rel_path="app.py", extension=".py", size=0, language="python")
        tracker = TaintTracker()
        findings = tracker.analyze(fi)
        assert len(findings) >= 1
        Path(tmp).unlink()

    def test_unsupported_language_returns_empty(self):
        fi = FileInfo(path=Path("test.rs"), rel_path="test.rs", extension=".rs", size=0, language="rust")
        tracker = TaintTracker()
        findings = tracker.analyze(fi)
        assert findings == []

    def test_find_tainted_vars_regex(self):
        lines = [
            'user_input = request.GET.get("id")',
            'safe = 42',
        ]
        tracker = TaintTracker()
        tainted = tracker._find_tainted_vars_regex("\n".join(lines), lines, "python")
        assert "user_input" in tainted
        assert "safe" not in tainted

    def test_propagate_taint_regex(self):
        lines = [
            'user_input = request.GET.get("x")',
            'a = user_input',
            'b = a',
        ]
        tracker = TaintTracker()
        tainted = tracker._propagate_taint_regex("\n".join(lines), lines, {"user_input"})
        assert "a" in tainted
        assert "b" in tainted

    def test_build_source_indicator_pattern(self):
        tracker = TaintTracker()
        pattern = tracker._build_source_indicator_pattern("python")
        assert pattern.search('request.GET')
        assert pattern.search('input()')
        assert not pattern.search('random_variable')

    def test_extract_assignment(self):
        tracker = TaintTracker()
        assignments = {}
        tracker._extract_assignment("x = user_input", assignments)
        assert assignments == {"x": "user_input"}

    def test_extract_assignment_no_match(self):
        tracker = TaintTracker()
        assignments = {"existing": "val"}
        tracker._extract_assignment("if True:", assignments)
        assert assignments == {"existing": "val"}

    def test_propagate_taint(self):
        tracker = TaintTracker()
        assignments = {"a": "user_input", "b": "a", "c": "safe"}
        propagated = tracker._propagate_taint(assignments, {"user_input"})
        assert "a" in propagated
        assert "b" in propagated
        assert "c" not in propagated

    def test_skip_unsupported_lang(self):
        content = 'user_input = prompt()'
        with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False) as f:
            f.write(content)
            tmp = f.name
        fi = FileInfo(path=Path(tmp), rel_path="test.js", extension=".js", size=0, language="javascript")
        tracker = TaintTracker()
        findings = tracker.analyze(fi)
        assert isinstance(findings, list)
        Path(tmp).unlink()
