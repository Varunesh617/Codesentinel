import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from codesentinel.fix.engine import FixEngine
from codesentinel.fix.cache import FixCache
from codesentinel.models.config import FixConfig
from codesentinel.models.finding import Category, Confidence, Finding, Severity


class TestFixEngine:
    @pytest.fixture
    def engine(self):
        return FixEngine(config=FixConfig(enabled=False))

    @pytest.fixture
    def finding(self):
        return Finding(
            title="SQL Injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file="test.py",
            line=5,
            description="test description",
            evidence="cursor.execute(f'SELECT * FROM users WHERE id = {user_input}')",
            fix="use parameterized query",
            category=Category.SECURITY,
            cwe="CWE-89",
        )

    def test_generate_fix_sql_injection(self, engine, finding):
        code_lines = [
            "import sqlite3",
            "conn = sqlite3.connect('db.sqlite')",
            "cursor = conn.cursor()",
            "user_input = request.GET.get('id')",
            "cursor.execute(f\"SELECT * FROM users WHERE id = {user_input}\")",
        ]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is not None
        assert result.source == "template"
        assert result.confidence == 1.0

    def test_generate_fix_command_injection(self, engine):
        finding = Finding(
            title="Command Injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file="test.py",
            line=2,
            description="test",
            evidence="subprocess.call('ls', shell=True)",
            fix="remove shell=True",
            category=Category.SECURITY,
            cwe="CWE-78",
        )
        code_lines = [
            "import subprocess",
            "subprocess.call('ls -la', shell=True)",
        ]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is not None
        assert result.source == "template"
        assert "shell=False" in result.fix_code

    def test_generate_fix_hardcoded_secret(self, engine):
        finding = Finding(
            title="Hardcoded Secrets",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file="test.py",
            line=1,
            description="test",
            evidence="API_KEY = 'sk-123456'",
            fix="use env var",
            category=Category.SECURITY,
            cwe="CWE-798",
        )
        code_lines = [
            "API_KEY = 'sk-123456'",
        ]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is not None
        assert result.source == "template"

    def test_generate_fix_eval(self, engine):
        finding = Finding(
            title="Unsafe Eval/Exec Usage",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file="test.py",
            line=1,
            description="test",
            evidence="eval(user_input)",
            fix="use ast.literal_eval",
            category=Category.SECURITY,
            cwe="CWE-95",
        )
        code_lines = [
            "eval(user_input)",
        ]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is not None
        assert "ast.literal_eval" in result.fix_code

    def test_generate_fix_weak_crypto_md5(self, engine):
        finding = Finding(
            title="Weak Cryptography",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            file="test.py",
            line=1,
            description="test",
            evidence="hashlib.md5()",
            fix="use sha256",
            category=Category.SECURITY,
            cwe="CWE-327",
        )
        code_lines = [
            "hashlib.md5(data)",
        ]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is not None
        assert "sha256" in result.fix_code

    def test_generate_fix_deserialization(self, engine):
        finding = Finding(
            title="Unsafe Deserialization",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file="test.py",
            line=1,
            description="test",
            evidence="pickle.load(data)",
            fix="use json",
            category=Category.SECURITY,
            cwe="CWE-502",
        )
        code_lines = [
            "pickle.load(data)",
        ]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is not None
        assert "json.load" in result.fix_code

    def test_generate_fix_subprocess(self, engine):
        finding = Finding(
            title="Dangerous Subprocess Usage",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            file="test.py",
            line=1,
            description="test",
            evidence="subprocess.run('cmd', shell=True)",
            fix="remove shell",
            category=Category.SECURITY,
            cwe="CWE-78",
        )
        code_lines = [
            "subprocess.run('cmd', shell=True)",
        ]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is not None
        assert "shell=False" in result.fix_code

    def test_generate_fix_unknown_returns_none(self, engine):
        finding = Finding(
            title="Unknown Finding Type",
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            file="test.py",
            line=1,
            description="test",
            evidence="something",
            fix="",
            category=Category.SECURITY,
            cwe="",
        )
        code_lines = ["x = 1"]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is None

    def test_apply_fix_single_line(self, engine):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("evil = eval(user_input)\n")
            tmp = f.name
        finding = Finding(
            title="Unsafe Eval/Exec Usage",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file=tmp,
            line=1,
            description="test",
            evidence="eval(user_input)",
            fix="use ast.literal_eval",
            category=Category.SECURITY,
            cwe="CWE-95",
        )
        result = engine.apply_fix(finding, "fixed_line()", Path(tmp))
        assert result is True
        content = Path(tmp).read_text().strip()
        assert content == "fixed_line()"
        Path(tmp).unlink()

    def test_apply_fix_invalid_line(self, engine):
        finding = Finding(
            title="test",
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            file="test.py",
            line=999,
            description="test",
            evidence="",
            fix="",
            category=Category.SECURITY,
            cwe="",
        )
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("x = 1\n")
            tmp = f.name
        result = engine.apply_fix(finding, "fix", Path(tmp))
        assert result is False
        Path(tmp).unlink()

    def test_register_templates(self, engine):
        assert "SQL Injection" in engine.TEMPLATES
        assert "Command Injection" in engine.TEMPLATES
        assert "Hardcoded Secrets" in engine.TEMPLATES
        assert "Unsafe Eval/Exec Usage" in engine.TEMPLATES
        assert "Unsafe Deserialization" in engine.TEMPLATES
        assert "Weak Cryptography" in engine.TEMPLATES
        assert len(engine.TEMPLATES) >= 7

    def test_fix_path_traversal(self, engine):
        finding = Finding(
            title="Path Traversal",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file="test.py",
            line=1,
            description="test",
            evidence="open(f'/var/{filename}', 'r')",
            fix="use realpath",
            category=Category.SECURITY,
            cwe="CWE-22",
        )
        code_lines = [
            "open(f'/var/{filename}', 'r')",
        ]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is not None
        assert "realpath" in result.fix_code

    def test_fix_open_redirect(self, engine):
        finding = Finding(
            title="Open Redirect",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            file="test.py",
            line=1,
            description="test",
            evidence="redirect(url)",
            fix="validate redirect",
            category=Category.SECURITY,
            cwe="CWE-601",
        )
        code_lines = [
            "redirect(url)",
        ]
        result = engine.generate_fix(finding, Path("test.py"), code_lines)
        assert result is not None
        assert "ALLOWED_HOSTS" in result.fix_code

    # ── Import insertion tests (Batch Fix) ──

    def test_batch_inserts_import_os(self, engine):
        """Path Traversal template needs `import os` at line 0."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("open(f'/var/{x}', 'r')")
            tmp = f.name
        finding = Finding(
            title="Path Traversal",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file=tmp,
            line=1,
            description="test",
            evidence="open(f'/var/{x}', 'r')",
            fix="use realpath",
            category=Category.SECURITY,
            cwe="CWE-22",
        )
        result, fixed, stats = engine.generate_batch_fix(
            Path(tmp), [finding]
        )
        Path(tmp).unlink()
        assert result is not None
        assert result.startswith("import os")
        assert len(fixed) == 1

    def test_batch_inserts_import_ast(self, engine):
        """Unsafe Eval template needs `import ast` at line 0."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("x = 1\neval(user_input)")
            tmp = f.name
        finding = Finding(
            title="Unsafe Eval/Exec Usage",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file=tmp,
            line=2,
            description="test",
            evidence="eval(user_input)",
            fix="use ast.literal_eval",
            category=Category.SECURITY,
            cwe="CWE-95",
        )
        result, fixed, stats = engine.generate_batch_fix(
            Path(tmp), [finding]
        )
        Path(tmp).unlink()
        assert result is not None
        assert "import ast" in result.splitlines()[0]
        assert "ast.literal_eval" in result
        assert stats["template"] == 1

    def test_batch_skips_import_when_already_present(self, engine):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("import os\nopen(f'/tmp/{x}', 'r')\n")
            tmp = f.name
        finding = Finding(
            title="Path Traversal",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file=tmp,
            line=2,
            description="test",
            evidence="open('/tmp/{x}', 'r')",
            fix="use realpath",
            category=Category.SECURITY,
            cwe="CWE-22",
        )
        result, fixed, stats = engine.generate_batch_fix(Path(tmp), [finding])
        Path(tmp).unlink()
        assert result is not None
        # Should NOT have duplicated "import os"
        assert result.count("import os") == 1
        assert len(fixed) == 1

    # ── LLM batch / split paths ──

    def test_batch_uses_llm_batch_when_full_succeeds(self, engine):
        """LLM-only findings use batch path when provider succeeds."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("bad_code()")
            tmp = f.name
        engine.ai_provider = MagicMock()
        engine.ai_provider.name = "mock"
        engine.ai_provider.is_available.return_value = True
        engine.ai_provider.generate_full_file_fix.return_value = "patched = 1"

        finding = Finding(
            id="llm-only-1",
            title="Some New Pattern",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file=tmp,
            line=1,
            description="test",
            evidence="bad_code()",
            fix="",
            category=Category.SECURITY,
            cwe="",
        )
        result, fixed, stats = engine.generate_batch_fix(
            Path(tmp), [finding]
        )
        Path(tmp).unlink()
        assert result is not None
        assert len(fixed) == 1
        assert stats["llm_batch"] == 1

    def test_batch_falls_back_to_llm_split(self, engine):
        """LLM-only findings fall back to split when full batch fails."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("bad_code()")
            tmp = f.name
        engine.ai_provider = MagicMock()
        engine.ai_provider.name = "mock"
        engine.ai_provider.is_available.return_value = True
        # Full batch fails, split succeeds for single finding
        engine.ai_provider.generate_full_file_fix.side_effect = [None, "patched = 1"]

        finding = Finding(
            id="llm-only-1",
            title="Some New Pattern",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file=tmp,
            line=1,
            description="test",
            evidence="bad_code()",
            fix="",
            category=Category.SECURITY,
            cwe="",
        )
        result, fixed, stats = engine.generate_batch_fix(
            Path(tmp), [finding]
        )
        Path(tmp).unlink()
        assert result is not None
        assert len(fixed) == 1
        assert stats["llm_split"] == 1

    def test_batch_respects_max_iterations(self, engine):
        """generate_batch_fix should not infinite-loop."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("x = 1\n" * 10)
            tmp = f.name
        engine.ai_provider = MagicMock()
        engine.ai_provider.name = "mock"
        engine.ai_provider.is_available.return_value = True
        engine.ai_provider.generate_full_file_fix.return_value = None

        findings = [
            Finding(
                id=f"fail-{i}",
                title=f"Unknown Pattern {i}",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                file=tmp,
                line=i + 1,
                description="test",
                evidence="x",
                fix="",
                category=Category.SECURITY,
                cwe="",
            )
            for i in range(5)
        ]
        result, fixed, stats = engine.generate_batch_fix(
            Path(tmp), findings
        )
        Path(tmp).unlink()
        assert result is None
        assert stats["failed"] == 5

    # ── Cache path ──

    def test_generate_fix_cache_hit(self, engine):
        class MockCache:
            def get(self, finding, code_lines, provider):
                return "cached_fix()"
            def set(self, finding, code_lines, fix_code, provider):
                pass
        engine.cache = MockCache()  # type: ignore[assignment]
        finding = Finding(
            title="Command Injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file="test.py",
            line=1,
            description="test",
            evidence="subprocess.call('ls', shell=True)",
            fix="remove shell=True",
            category=Category.SECURITY,
            cwe="CWE-78",
        )
        result = engine.generate_fix(finding, Path("test.py"), ["subprocess.call('ls', shell=True)"])
        assert result is not None
        assert result.source == "cache"
        assert result.fix_code == "cached_fix()"

    # ── Provider selection ──

    def test_select_provider_ai_for_security(self, engine):
        engine.fast_provider = MagicMock()
        engine.ai_provider = MagicMock()
        finding = Finding(
            title="SQL Injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file="test.py",
            line=1,
            description="test",
            evidence="x",
            fix="",
            category=Category.SECURITY,
            cwe="",
        )
        provider = engine._select_provider(finding)
        assert provider is engine.ai_provider

    def test_select_provider_fast_for_best_practice(self, engine):
        engine.fast_provider = MagicMock()
        engine.ai_provider = MagicMock()
        finding = Finding(
            title="Bare Except Clause",
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            file="test.py",
            line=1,
            description="test",
            evidence="except:",
            fix="",
            category=Category.BEST_PRACTICE,
            cwe="",
        )
        provider = engine._select_provider(finding)
        assert provider is engine.fast_provider

    # ── apply_fix multi-line ──

    def test_apply_fix_multi_line(self, engine):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("line1\neval(user_input)\nline3\n")
            tmp = f.name
        finding = Finding(
            title="Unsafe Eval/Exec Usage",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file=tmp,
            line=2,
            description="test",
            evidence="eval(user_input)",
            fix="use ast.literal_eval",
            category=Category.SECURITY,
            cwe="CWE-95",
        )
        multi_fix = "first_line()\nsecond_line()"
        result = engine.apply_fix(finding, multi_fix, Path(tmp))
        assert result is True
        lines = Path(tmp).read_text().splitlines()
        assert lines == ["line1", "first_line()", "second_line()", "line3"]
        Path(tmp).unlink()

    # ── _validate_target_path ──

    def test_validate_target_path_valid(self, engine):
        root = Path(tempfile.mkdtemp())
        target = root / "sub" / "file.py"
        target.parent.mkdir(parents=True)
        target.write_text("x")
        resolved = engine._validate_target_path(root, target)
        assert resolved == target.resolve()
        target.unlink()
        target.parent.rmdir()
        root.rmdir()

    def test_validate_target_path_traversal_blocked(self, engine):
        root = Path(tempfile.mkdtemp())
        outside = Path(tempfile.mkdtemp()) / "evil.py"
        outside.write_text("x")
        with pytest.raises(PermissionError, match="Path traversal blocked"):
            engine._validate_target_path(root, outside)
        outside.unlink()
        outside.parent.rmdir()
        root.rmdir()

    # ── generate_fix no code_lines ──

    def test_generate_fix_reads_file_when_no_lines(self, engine):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write("import subprocess\nsubprocess.call('ls -la', shell=True)\n")
            tmp = f.name
        finding = Finding(
            title="Command Injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            file=tmp,
            line=2,
            description="test",
            evidence="subprocess.call('ls', shell=True)",
            fix="remove shell=True",
            category=Category.SECURITY,
            cwe="CWE-78",
        )
        result = engine.generate_fix(finding, Path(tmp))
        assert result is not None
        assert result.source == "template"
        Path(tmp).unlink()

    def test_generate_fix_no_template_missing_file(self, engine):
        result = engine.generate_fix(
            Finding(
                title="Command Injection",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                file="nonexistent.py",
                line=1,
                description="test",
                evidence="",
                fix="",
                category=Category.SECURITY,
                cwe="",
            ),
            Path("nonexistent.py"),
        )
        assert result is None

    # ── Template coverage for all registered titles ──

    def test_all_templates_registered(self, engine):
        # Ensure every TEMPLATES entry has a matching _fix_ method
        for title in engine.TEMPLATES:
            fn = engine.TEMPLATES[title]
            assert callable(fn)
